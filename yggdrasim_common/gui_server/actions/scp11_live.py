# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""SCP11 eSIM management Command Center actions.

Registers every SCP11/live/console command as a Command Center action so
the GUI can drive the same surface the CLI does. Dispatchers are
deliberately short-lived: each call opens a fresh PC/SC channel, runs a
    single console command (either directly on the orchestrator or via a
    headless ``SCP11Console`` instance), and tears the channel down again.

Action tranches (register order kept in sync with the section headers
further down so the sidebar groups render predictably):

* **Read-only** (``get_eid``, ``list_profiles``, ``get_smdp``,
  ``list_notifications``, ``euicc_info1/2``, ``get_rat``, ``get_certs``,
  ``get_eim_config``, ``aids``, ``scan``, ``status``, ``read_metadata``,
  ``get_metadata``, ``get_pol``, ``get_all_data``, ``get_es9``,
  ``es9_cert_info``). Safe to run at any time; no confirmation gate.
* **Config writes** (``set_smdp``, ``set_es9``, ``set_es9_tls``,
  ``set_es9_ca``). Mutates inventory / config files; each spec carries a
  ``confirm`` checkbox.
* **Card mutations** (``enable_profile``, ``disable_profile``,
  ``delete_profile``, ``reset_card``,
  ``remove_notification``, ``clear_notifications``, ``set_pol``,
  ``store_metadata``). Every one gates on the same ``confirm`` checkbox
  the config writes use.
* **Streaming flows** (``discover``, ``eim_authenticate``,
  ``eim_download``, ``eim_listen``, ``download_profile``, ``flow``,
  ``verify_scp11``). Async-generator dispatchers tee the console /
  orchestrator stdout into the WS action stream.

All card-touching actions accept an optional ``reader`` name that the
action layer normalises back into a ``reader_index`` before the channel
is opened. The destructive ``confirm`` field is a per-call form input --
it is intentionally **not** wired to an environment flag, so it never
shows up in the GUI env config surface.
"""

from __future__ import annotations

import asyncio
import contextlib
import importlib
import io
import logging
import re
import threading
import time
import traceback
from dataclasses import replace
from typing import Any, AsyncIterator, Callable, Optional

from .eim_builder import SEND_DESCRIPTION, SEND_FIELDS, builder_inputs_from_form, save_form_configuration
from ..live_trace import configure_channel_trace, live_trace_sink
from .registry import ActionContext, ActionField, ActionSpec, get_registry
from yggdrasim_common.cancellation import attach_cancel_event


_LOGGER = logging.getLogger("yggdrasim.gui.actions.scp11_live")

# ProfileInfoListRequest naming every ProfileInfo member this action renders.
# SGP.22 v3.1 §5.7.15: 'BF2D00' returns only the default set, which excludes
# profile policy rules '99' and the SGP.32 members '9F26' / '9F67' / '9F7B',
# so the fallback columns are unanswerable without a '5C' tag list. The list
# names exactly what this action returns; icon '94' alone would add up to
# 1024 bytes per Profile that nothing here displays.
_PROFILE_INFO_TAGGED_REQUEST = bytes.fromhex(
    "BF2D115C0F5A4F9F7090919295999F269F679F7B"
)


def _provider_module(submodule: str) -> Any:
    """Import a module from the single eSIM management relay provider."""
    return importlib.import_module(f"SCP11.live.{submodule}")


# ----------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------


def _resolve_reader_index(reader_name: str) -> int:
    """Map a reader name back to a ``reader_index`` (0 if empty).

    A registered remote reader resolves first, to ``REMOTE_READER_INDEX``;
    ``_build_apdu_channel`` opens the relay channel for that name.
    """
    from yggdrasim_common.card_backend import is_virtual_reader_name
    from yggdrasim_common.remote_readers import REMOTE_READER_INDEX, is_remote_reader

    cleaned = str(reader_name or "").strip()
    if is_remote_reader(cleaned):
        return REMOTE_READER_INDEX
    if len(cleaned) == 0 or is_virtual_reader_name(cleaned):
        return 0
    try:
        from smartcard.System import readers as list_pcsc_readers
    except ImportError as error:
        raise RuntimeError("pyscard is not installed -- cannot pick reader by name.") from error
    for idx, reader in enumerate(list_pcsc_readers()):
        if str(reader) == cleaned:
            return idx
    raise RuntimeError(f"reader not found: {cleaned!r}")


def _build_apdu_channel(reader_index: int, reader_name: str = "") -> Any:
    """Open the APDU channel for the chosen reader: PC/SC, or the relay for a remote one."""
    from yggdrasim_common.remote_readers import REMOTE_READER_INDEX

    transport = _provider_module("transport")
    if int(reader_index) == REMOTE_READER_INDEX:
        RemoteApduChannel = getattr(transport, "RemoteApduChannel")
        return configure_channel_trace(RemoteApduChannel(str(reader_name or ""), quiet_apdu_logging=True))
    PcscApduChannel = getattr(transport, "PcscApduChannel")
    return configure_channel_trace(PcscApduChannel(reader_index=reader_index, quiet_apdu_logging=True))


def _close_apdu_channel(channel: Any) -> None:
    """Best-effort disconnect; swallow any PC/SC teardown errors."""
    if channel is None:
        return
    connection = getattr(channel, "_conn", None)
    if connection is None:
        return
    try:
        connection.disconnect()
    except Exception:  # noqa: BLE001 -- cleanup path
        pass


def _make_orchestrator(reader_index: int, reader_name: str = "") -> tuple[Any, Any, Any]:
    """Instantiate ``SGP22Orchestrator`` with a per-call APDU channel.

    Returns ``(orchestrator, channel, cfg)``; the caller must close the
    channel when it is done. ``SGP22Orchestrator.__init__`` is a cheap
    state-dict setup, so constructing one per call is acceptable for
    read-only probes.
    """
    SGPConfig = getattr(_provider_module("config"), "SGPConfig")
    SGP22Orchestrator = getattr(_provider_module("orchestrator"), "SGP22Orchestrator")

    base_cfg = SGPConfig()
    cfg = replace(base_cfg, READER_INDEX=int(reader_index), READER_NAME=str(reader_name or ""))
    channel = _build_apdu_channel(int(reader_index), reader_name)
    orchestrator = SGP22Orchestrator(cfg=cfg, apdu_channel=channel)
    return orchestrator, channel, cfg


def _tlv_parse(data: bytes) -> dict[int, Any]:
    """Parse a BER-TLV blob into a ``{tag_int: value_or_list}`` dict.

    Delegates to the SCP03 ``TlvParser`` (already shipped, multi-byte tag
    aware). Kept as a local helper so the import is lazy and does not
    block action-module registration when the parser is missing.
    """
    from SCP03.core.utils import TlvParser

    return TlvParser.parse(data)


def _tlv_first(parsed: dict[int, Any], tag: int, default: Any = None) -> Any:
    from SCP03.core.utils import TlvParser

    return TlvParser.get_first(parsed, tag, default)


def _tlv_as_list(value: Any) -> list[Any]:
    from SCP03.core.utils import TlvParser

    return TlvParser.as_list(value)


# ----------------------------------------------------------------------
# EID
# ----------------------------------------------------------------------


def _dispatch_get_eid(
    ctx: ActionContext,
    *,
    reader: Any = None,
) -> dict[str, Any]:
    """Return the EID: ES10 GetEID behind the connect phase, the ECASD read for a card without it.

    SGP.22 v3.1 §5.7.20 (SGP.32 v1.3 §5.9.19) defines GetEID on the ISD-R,
    which needs the connect phase: the IPAd declaration and the ISD-R
    selected. A connect phase that fails leaves the ECASD read, which needs
    neither.
    """
    reader_name = str(reader or "")
    reader_index = _resolve_reader_index(reader_name)
    orchestrator, channel, _cfg = _make_orchestrator(reader_index, reader_name)
    trace_sink = live_trace_sink()
    note_parts: list[str] = []
    try:
        with contextlib.redirect_stdout(trace_sink), contextlib.redirect_stderr(trace_sink):
            try:
                orchestrator._phase_connect()
            except Exception as error:  # noqa: BLE001 -- the ECASD read below needs no connect phase
                note_parts.append(f"connect phase failed: {type(error).__name__}: {error}")
            eid = orchestrator._read_card_eid(reselect_isdr=False)
    finally:
        _close_apdu_channel(channel)

    eid_text = str(eid or "").strip()
    ok = len(eid_text) > 0
    raw_hex = ""
    try:
        raw_hex = str(getattr(orchestrator, "_last_eid_raw_hex", "") or "")
    except Exception:  # noqa: BLE001
        raw_hex = ""
    return {
        "reader_index": reader_index,
        "reader_name": reader_name or "(default)",
        "eid": eid_text,
        "eid_length": len(eid_text),
        "ok": ok,
        "raw_hex": raw_hex,
        "note": "; ".join(
            note_parts
            + [
                "EID read with ES10 GetEID on the ISD-R (GET DATA 5A on the ECASD for a card without it)."
                if ok
                else "No EID returned; verify the card is seated and the ISD-R is addressable."
            ]
        ),
        "trace": _strip_ansi(trace_sink.getvalue()),
    }


# ----------------------------------------------------------------------
# Profiles list
# ----------------------------------------------------------------------


def _profile_info_entries(parsed: dict[int, Any]) -> list[Any]:
    """Pull the ``E3`` ProfileInfo blocks out of a parsed BF2D response.

    ``ProfileInfoListResponse`` nests them two levels down --
    ``BF2D`` → ``profileInfoListOk`` (``A0``) → ``E3`` -- so a flat lookup for
    ``E3`` on the parse root finds nothing. Both outer layers are treated as
    optional so a caller holding an already-unwrapped fragment still works.
    """
    node: Any = parsed
    for tag in (0xBF2D, 0xA0):
        if not isinstance(node, dict):
            return []
        if tag in node:
            node = _tlv_first(node, tag)
    if not isinstance(node, dict):
        return []
    return _tlv_as_list(node.get(0xE3))


def _decode_profile_entry(entry: Any) -> dict[str, Any]:
    """Decode one ``E3`` ProfileInfo block into a dict row.

    ``entry`` is either the nested dict returned by :class:`TlvParser`
    (when the parser walked into ``E3``) or the raw bytes (if the parse
    stopped early). This function copes with both.
    """
    parsed: dict[int, Any]
    if isinstance(entry, dict):
        parsed = entry
    elif isinstance(entry, (bytes, bytearray)):
        try:
            parsed = _tlv_parse(bytes(entry))
        except Exception:  # noqa: BLE001 -- report a raw row
            return {
                "iccid": "",
                "state": "",
                "profile_class": "",
                "nickname": "",
                "aid": "",
                "raw_hex": bytes(entry).hex().upper(),
            }
    else:
        return {
            "iccid": "",
            "state": "",
            "profile_class": "",
            "nickname": "",
            "aid": "",
            "raw_hex": "",
        }

    aid_bytes = _tlv_first(parsed, 0x4F) or _tlv_first(parsed, 0xA0)
    iccid_bytes = _tlv_first(parsed, 0x5A)
    state_bytes = _tlv_first(parsed, 0x9F70, b"\x00")
    class_bytes = _tlv_first(parsed, 0x95, b"\x02")
    name_bytes = (
        _tlv_first(parsed, 0x90)
        or _tlv_first(parsed, 0x92)
        or _tlv_first(parsed, 0x91)
    )

    aid_hex = aid_bytes.hex().upper() if isinstance(aid_bytes, (bytes, bytearray)) else ""
    iccid_hex = iccid_bytes.hex().upper() if isinstance(iccid_bytes, (bytes, bytearray)) else ""
    iccid_display = _swap_nibbles(iccid_hex)

    state_int = (
        int.from_bytes(bytes(state_bytes), "big") if isinstance(state_bytes, (bytes, bytearray)) else 0
    )
    state = "ENABLED" if state_int == 1 else "DISABLED"

    class_int = (
        int.from_bytes(bytes(class_bytes), "big") if isinstance(class_bytes, (bytes, bytearray)) else 2
    )
    class_map = {0: "TEST", 1: "PROV", 2: "OPER"}
    profile_class = class_map.get(class_int, "OPER")

    nickname = ""
    if isinstance(name_bytes, (bytes, bytearray)):
        try:
            nickname = bytes(name_bytes).decode("utf-8", "ignore").strip()
        except Exception:  # noqa: BLE001
            nickname = bytes(name_bytes).hex().upper()
    if len(nickname) == 0 and len(iccid_display) > 0:
        nickname = f"ICCID-{iccid_display[-4:]}"

    return {
        "iccid": iccid_display,
        "iccid_raw_hex": iccid_hex,
        "state": state,
        "state_code": state_int,
        "profile_class": profile_class,
        "profile_class_code": class_int,
        "nickname": nickname,
        "aid": aid_hex,
        "fallback_attribute": _decode_optional_boolean(_tlv_first(parsed, 0x9F26)),
        "fallback_allowed": _decode_optional_boolean(_tlv_first(parsed, 0x9F67)),
        "ecall_indication": _decode_optional_boolean(_tlv_first(parsed, 0x9F7B)),
    }


def _decode_optional_boolean(value: Any) -> Optional[bool]:
    """Read a DER BOOLEAN that the eUICC omits when it holds its DEFAULT.

    SGP.32 §2.11.1.1 gives ``fallbackAttribute`` DEFAULT FALSE, so an absent
    tag means FALSE -- but only in a response to a tag list that named it.
    ``None`` therefore means "the eUICC said nothing", which the caller
    resolves against whether the tag list was honoured.
    """
    if isinstance(value, (bytes, bytearray)) and len(value) > 0:
        return bytes(value)[0] != 0x00
    return None


def _swap_nibbles(value: str) -> str:
    """Swap every nibble pair, stripping any trailing ``F`` padding.

    Used to render ICCIDs from their on-card byte encoding
    (low-nibble-first BCD) back into the canonical display order.
    """
    cleaned = str(value or "").upper()
    if len(cleaned) % 2 != 0:
        return cleaned
    swapped_chars: list[str] = []
    for index in range(0, len(cleaned), 2):
        swapped_chars.append(cleaned[index + 1])
        swapped_chars.append(cleaned[index])
    result = "".join(swapped_chars)
    while result.endswith("F"):
        result = result[:-1]
    return result


def _dispatch_list_profiles(
    ctx: ActionContext,
    *,
    reader: Any = None,
) -> dict[str, Any]:
    """Fetch ``ProfilesInfo`` (``BF2D``) and return a decoded table."""
    reader_name = str(reader or "")
    reader_index = _resolve_reader_index(reader_name)
    orchestrator, channel, _cfg = _make_orchestrator(reader_index, reader_name)

    rows: list[dict[str, Any]] = []
    raw_hex = ""
    sw_info = "9000"
    note_parts: list[str] = []
    tag_list_honoured = True
    trace_sink = live_trace_sink()
    try:
        with contextlib.redirect_stdout(trace_sink), contextlib.redirect_stderr(trace_sink):
            orchestrator._phase_connect()
            try:
                raw = orchestrator._send_es10b_store_data(
                    _PROFILE_INFO_TAGGED_REQUEST,
                    "GUI: GetProfilesInfo [TAGGED]",
                )
            except Exception as tag_error:  # noqa: BLE001 -- eUICC MAY refuse the tag list
                tag_list_honoured = False
                note_parts.append(f"tag list refused ({tag_error}); default set only")
                raw = orchestrator._send_es10b_store_data(
                    bytes.fromhex("BF2D00"),
                    "GUI: GetProfilesInfo",
                )
        raw_hex = raw.hex().upper()
        entries = _profile_info_entries(_tlv_parse(raw))
        for entry in entries:
            row = _decode_profile_entry(entry)
            if tag_list_honoured:
                # SGP.32 §2.11.1.1: fallbackAttribute is DEFAULT FALSE and the
                # other two are treated as FALSE when absent -- but an absence
                # only carries that meaning once the tag was asked for.
                for key in ("fallback_attribute", "fallback_allowed", "ecall_indication"):
                    if row[key] is None:
                        row[key] = False
            rows.append(row)
        if len(rows) == 0:
            note_parts.append("no E3 profile records in response")
    except Exception as error:  # noqa: BLE001 -- surface transport/TLV failures
        sw_info = "error"
        note_parts.append(f"{type(error).__name__}: {error}")
    finally:
        _close_apdu_channel(channel)

    return {
        "reader_index": reader_index,
        "reader_name": reader_name or "(default)",
        "count": len(rows),
        "rows": rows,
        "tag_list_honoured": tag_list_honoured,
        "raw_hex": raw_hex,
        "sw": sw_info,
        "note": "; ".join(note_parts) if note_parts else "ok",
        "trace": _strip_ansi(trace_sink.getvalue()),
    }


# ----------------------------------------------------------------------
# Configured SM-DP+ / SM-DS
# ----------------------------------------------------------------------


def _dispatch_get_smdp(
    ctx: ActionContext,
    *,
    reader: Any = None,
) -> dict[str, Any]:
    """Fetch ``EuiccConfiguredData`` (``BF3C``) and return the addresses."""
    reader_name = str(reader or "")
    reader_index = _resolve_reader_index(reader_name)
    orchestrator, channel, _cfg = _make_orchestrator(reader_index, reader_name)
    trace_sink = live_trace_sink()
    raw_hex = ""
    lines: list[dict[str, str]] = []
    note_parts: list[str] = []
    try:
        with contextlib.redirect_stdout(trace_sink), contextlib.redirect_stderr(trace_sink):
            orchestrator._phase_connect()
            raw = orchestrator._send_es10b_store_data(
                bytes.fromhex("BF3C00"),
                "GUI: GetEuiccConfiguredData",
            )
        raw_hex = raw.hex().upper()
        parsed = _tlv_parse(raw)
        configured = _tlv_first(parsed, 0xBF3C)
        if isinstance(configured, dict):
            smdp_bytes = _tlv_first(configured, 0x80)
            smds_bytes = _tlv_first(configured, 0x81)
            if isinstance(smdp_bytes, (bytes, bytearray)):
                lines.append({
                    "label": "Default SM-DP+",
                    "value": bytes(smdp_bytes).decode("utf-8", "ignore").strip(),
                    "indent": 0,
                })
            else:
                lines.append({"label": "Default SM-DP+", "value": "(not set)", "indent": 0})
            if isinstance(smds_bytes, (bytes, bytearray)):
                lines.append({
                    "label": "Root SM-DS",
                    "value": bytes(smds_bytes).decode("utf-8", "ignore").strip(),
                    "indent": 0,
                })
            else:
                lines.append({"label": "Root SM-DS", "value": "(not set)", "indent": 0})
        else:
            note_parts.append("response did not contain a BF3C wrapper")
    except Exception as error:  # noqa: BLE001
        note_parts.append(f"{type(error).__name__}: {error}")
    finally:
        _close_apdu_channel(channel)

    return {
        "reader_index": reader_index,
        "reader_name": reader_name or "(default)",
        "detail_lines": lines,
        "validation_lines": [],
        "input_length": len(bytes.fromhex(raw_hex)) if raw_hex else 0,
        "raw_hex": raw_hex,
        "note": "; ".join(note_parts) if note_parts else "ok",
        "trace": _strip_ansi(trace_sink.getvalue()),
    }


# ----------------------------------------------------------------------
# Notifications (BF28)
# ----------------------------------------------------------------------


def _dispatch_list_notifications(
    ctx: ActionContext,
    *,
    reader: Any = None,
) -> dict[str, Any]:
    """Fetch pending notifications (``BF28``) and return a table."""
    reader_name = str(reader or "")
    reader_index = _resolve_reader_index(reader_name)
    orchestrator, channel, _cfg = _make_orchestrator(reader_index, reader_name)
    trace_sink = live_trace_sink()
    rows: list[dict[str, Any]] = []
    raw_hex = ""
    note_parts: list[str] = []

    try:
        with contextlib.redirect_stdout(trace_sink), contextlib.redirect_stderr(trace_sink):
            orchestrator._phase_connect()
            raw = orchestrator._send_es10b_store_data(
                bytes.fromhex("BF2800"),
                "GUI: ListNotifications",
            )
        raw_hex = raw.hex().upper()
        parsed = _tlv_parse(raw)
        # Response shape: BF28 { A0 { metadata-list-entries }* }
        outer = _tlv_first(parsed, 0xBF28)
        if isinstance(outer, dict):
            list_payload = _tlv_first(outer, 0xA0)
            if isinstance(list_payload, dict):
                entries_iter = _collect_nested_entries(list_payload)
            else:
                entries_iter = []
        else:
            entries_iter = []
        for entry in entries_iter:
            rows.append(_decode_notification_entry(entry))
        if len(rows) == 0:
            note_parts.append("no pending notifications")
    except Exception as error:  # noqa: BLE001
        note_parts.append(f"{type(error).__name__}: {error}")
    finally:
        _close_apdu_channel(channel)

    return {
        "reader_index": reader_index,
        "reader_name": reader_name or "(default)",
        "count": len(rows),
        "rows": rows,
        "raw_hex": raw_hex,
        "note": "; ".join(note_parts) if note_parts else "ok",
        "trace": _strip_ansi(trace_sink.getvalue()),
    }


def _collect_nested_entries(payload: dict[int, Any]) -> list[Any]:
    """Extract every BF2F notification metadata block from an A0 wrapper.

    Some eUICC vendors wrap each entry in BF2F (as per SGP.22), others
    emit the entry directly. Accept both shapes.
    """
    entries = _tlv_as_list(payload.get(0xBF2F))
    if len(entries) > 0:
        return entries
    # Fallback: A0 may itself contain the entry tags directly. Return the
    # dict verbatim so the row decoder can pick what it needs.
    return [payload]


def _decode_notification_entry(entry: Any) -> dict[str, Any]:
    """Decode a single notification metadata block into a row."""
    parsed: dict[int, Any]
    if isinstance(entry, dict):
        parsed = entry
    elif isinstance(entry, (bytes, bytearray)):
        try:
            parsed = _tlv_parse(bytes(entry))
        except Exception:  # noqa: BLE001
            return {"seq": "", "event": "", "address": "", "iccid": "", "raw_hex": bytes(entry).hex().upper()}
    else:
        return {"seq": "", "event": "", "address": "", "iccid": "", "raw_hex": ""}

    seq_bytes = _tlv_first(parsed, 0x80)
    event_bytes = _tlv_first(parsed, 0x81)
    address_bytes = _tlv_first(parsed, 0x0C)
    iccid_bytes = _tlv_first(parsed, 0x5A)

    seq = (
        str(int.from_bytes(bytes(seq_bytes), "big"))
        if isinstance(seq_bytes, (bytes, bytearray))
        else ""
    )
    event_bitmap = (
        int.from_bytes(bytes(event_bytes), "big")
        if isinstance(event_bytes, (bytes, bytearray))
        else 0
    )
    event_labels: list[str] = []
    # SGP.22 §2.6.5 NotificationEvent bit positions (bit 7 = MSB of first byte).
    if event_bitmap & 0x80:
        event_labels.append("notificationInstall")
    if event_bitmap & 0x40:
        event_labels.append("notificationEnable")
    if event_bitmap & 0x20:
        event_labels.append("notificationDisable")
    if event_bitmap & 0x10:
        event_labels.append("notificationDelete")
    event_text = ",".join(event_labels) if len(event_labels) > 0 else f"0x{event_bitmap:02X}"

    address_text = (
        bytes(address_bytes).decode("utf-8", "ignore").strip()
        if isinstance(address_bytes, (bytes, bytearray))
        else ""
    )
    iccid_hex = (
        bytes(iccid_bytes).hex().upper() if isinstance(iccid_bytes, (bytes, bytearray)) else ""
    )
    iccid_display = _swap_nibbles(iccid_hex)

    return {
        "seq": seq,
        "event": event_text,
        "address": address_text,
        "iccid": iccid_display,
    }


# ----------------------------------------------------------------------
# EuiccInfo2 (BF22)
# ----------------------------------------------------------------------


def _dispatch_get_euicc_info2(
    ctx: ActionContext,
    *,
    reader: Any = None,
) -> dict[str, Any]:
    """Fetch ``EUICCInfo2`` (``BF22``) and return the raw hex + decoded summary."""
    reader_name = str(reader or "")
    reader_index = _resolve_reader_index(reader_name)
    orchestrator, channel, _cfg = _make_orchestrator(reader_index, reader_name)
    trace_sink = live_trace_sink()
    raw_hex = ""
    lines: list[dict[str, str]] = []
    note_parts: list[str] = []
    try:
        with contextlib.redirect_stdout(trace_sink), contextlib.redirect_stderr(trace_sink):
            orchestrator._phase_connect()
            raw = orchestrator._send_es10b_store_data(
                bytes.fromhex("BF2200"),
                "GUI: GetEUICCInfo2",
            )
        raw_hex = raw.hex().upper()
        lines = _build_euicc_info2_lines(raw)
        if len(lines) == 0:
            note_parts.append("response did not contain a BF22 wrapper")
    except Exception as error:  # noqa: BLE001
        note_parts.append(f"{type(error).__name__}: {error}")
    finally:
        _close_apdu_channel(channel)

    return {
        "reader_index": reader_index,
        "reader_name": reader_name or "(default)",
        "detail_lines": lines,
        "validation_lines": [],
        "input_length": len(bytes.fromhex(raw_hex)) if raw_hex else 0,
        "raw_hex": raw_hex,
        "note": "; ".join(note_parts) if note_parts else "ok",
        "trace": _strip_ansi(trace_sink.getvalue()),
    }


def _build_euicc_info2_lines(raw: bytes) -> list[dict[str, Any]]:
    """Use the shared ``build_euicc_info2_detail_lines`` helper if present."""
    try:
        from SCP03.logic.euicc_info2 import build_euicc_info2_detail_lines
    except ImportError:
        return []
    try:
        detail = build_euicc_info2_detail_lines(raw) or []
    except Exception:  # noqa: BLE001
        return []
    rows: list[dict[str, Any]] = []
    for entry in detail:
        if isinstance(entry, dict):
            label_text = str(entry.get("label") or entry.get("key") or "").strip()
            value_text = str(entry.get("value") or "").strip()
            indent = int(entry.get("indent") or 0)
        elif isinstance(entry, (list, tuple)) and len(entry) >= 2:
            indent = int(entry[0]) if len(entry) > 2 else 0
            label_text = str(entry[1] or "").strip()
            value_text = str(entry[2] or "").strip() if len(entry) > 2 else ""
        else:
            label_text = ""
            value_text = str(entry or "").strip()
            indent = 0
        if len(label_text) == 0 and len(value_text) == 0:
            continue
        rows.append({"label": label_text, "value": value_text, "indent": indent})
    return rows


def _build_euicc_info1_lines(raw: bytes) -> list[dict[str, Any]]:
    """Decode EUICCInfo1 (BF20) into key-value lines for the GUI."""
    try:
        from SCP03.logic.sgp32_decode import decode_euicc_info1_summary
    except ImportError:
        return []
    try:
        summary = decode_euicc_info1_summary(raw)
    except Exception:  # noqa: BLE001
        return []
    if len(summary) == 0:
        return []
    lines: list[dict[str, Any]] = []
    svn = str(summary.get("svn", "")).strip()
    if len(svn) > 0:
        lines.append({"label": "SVN", "value": svn, "indent": 0})
    lines.append({
        "label": "CI PK Verification Entries",
        "value": str(summary.get("ci_pk_verify_entries", 0)),
        "indent": 0,
    })
    lines.append({
        "label": "CI PK Signing Entries",
        "value": str(summary.get("ci_pk_sign_entries", 0)),
        "indent": 0,
    })
    return lines


def _build_rat_lines(raw: bytes) -> list[dict[str, Any]]:
    """Decode GetRAT (BF43) into key-value lines for the GUI."""
    try:
        from SCP03.logic.sgp32_decode import decode_rat_rules
    except ImportError:
        return []
    try:
        rules = decode_rat_rules(raw)
    except Exception:  # noqa: BLE001
        return []
    if len(rules) == 0:
        return [{"label": "Rules", "value": "0 (empty)", "indent": 0}]
    lines: list[dict[str, Any]] = []
    lines.append({"label": "Rules", "value": str(len(rules)), "indent": 0})
    first_rule = rules[0]
    if "pprIdsRaw" in first_rule:
        lines.append({"label": "PPR IDs (raw)", "value": str(first_rule["pprIdsRaw"]), "indent": 1})
    if "pprIds" in first_rule:
        lines.append({"label": "PPR IDs", "value": str(first_rule["pprIds"]), "indent": 1})
    if "pprFlagsRaw" in first_rule:
        lines.append({"label": "PPR Flags (raw)", "value": str(first_rule["pprFlagsRaw"]), "indent": 1})
    if "pprFlags" in first_rule:
        lines.append({"label": "PPR Flags", "value": str(first_rule["pprFlags"]), "indent": 1})
    operators = first_rule.get("allowedOperators", [])
    if isinstance(operators, list) and len(operators) > 0:
        lines.append({"label": "Allowed Operators", "value": str(len(operators)), "indent": 1})
        first_op = operators[0]
        if "mccMnc" in first_op:
            lines.append({"label": "First Operator MCC/MNC", "value": str(first_op["mccMnc"]), "indent": 2})
        if "gid1" in first_op:
            lines.append({"label": "First Operator GID1", "value": str(first_op["gid1"]), "indent": 2})
        if "gid2" in first_op:
            lines.append({"label": "First Operator GID2", "value": str(first_op["gid2"]), "indent": 2})
    return lines


def _build_certs_lines(raw: bytes) -> list[dict[str, Any]]:
    """Decode GetCerts (BF56) into key-value lines for the GUI."""
    try:
        from SCP03.logic.sgp32_decode import decode_get_certs_response
    except ImportError:
        return []
    try:
        decoded = decode_get_certs_response(raw)
    except Exception:  # noqa: BLE001
        return []
    if len(decoded) == 0:
        return [{"label": "Certificates", "value": "(empty)", "indent": 0}]
    lines: list[dict[str, Any]] = []
    if "error" in decoded:
        lines.append({"label": "Error", "value": str(decoded["error"]), "indent": 0})
        return lines
    eum = decoded.get("eumCertificate", b"")
    euicc = decoded.get("euiccCertificate", b"")
    eum_present = isinstance(eum, bytes) and len(eum) > 0
    euicc_present = isinstance(euicc, bytes) and len(euicc) > 0
    lines.append({
        "label": "EUM Certificate",
        "value": f"Present ({len(eum)} B)" if eum_present else "Absent",
        "indent": 0,
    })
    if eum_present:
        lines.append({
            "label": "EUM Certificate DER Hex",
            "value": eum.hex().upper(),
            "indent": 1,
        })
    lines.append({
        "label": "eUICC Certificate",
        "value": f"Present ({len(euicc)} B)" if euicc_present else "Absent",
        "indent": 0,
    })
    if euicc_present:
        lines.append({
            "label": "eUICC Certificate DER Hex",
            "value": euicc.hex().upper(),
            "indent": 1,
        })
    return lines


def _build_eim_config_lines(raw: bytes) -> list[dict[str, Any]]:
    """Decode GetEimConfigurationData (BF55) into key-value lines for the GUI."""
    try:
        from SCP03.logic.sgp32_decode import decode_eim_configuration_entries
    except ImportError:
        return []
    try:
        entries = decode_eim_configuration_entries(raw)
    except Exception:  # noqa: BLE001
        return []
    if len(entries) == 0:
        return [{"label": "eIM Entries", "value": "0 (empty)", "indent": 0}]
    lines: list[dict[str, Any]] = []
    lines.append({"label": "eIM Entries", "value": str(len(entries)), "indent": 0})
    first = entries[0]
    fqdn = str(first.get("eim_fqdn", "")).strip()
    eim_id = str(first.get("eim_id", "")).strip()
    eim_id_type = str(first.get("eim_id_type", "")).strip()
    counter = str(first.get("counter_value", "")).strip()
    protocol = str(first.get("supported_protocol", "")).strip()
    if len(fqdn) > 0:
        lines.append({"label": "First eIM FQDN", "value": fqdn, "indent": 1})
    if len(eim_id) > 0:
        lines.append({"label": "First eIM ID", "value": eim_id, "indent": 1})
    if len(eim_id_type) > 0:
        lines.append({"label": "First eIM ID Type", "value": eim_id_type, "indent": 1})
    if len(counter) > 0:
        lines.append({"label": "First eIM Counter", "value": counter, "indent": 1})
    if len(protocol) > 0:
        lines.append({"label": "First eIM Protocol", "value": protocol, "indent": 1})
    return lines


# ----------------------------------------------------------------------
# Utilities
# ----------------------------------------------------------------------


_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def _strip_ansi(text: str) -> str:
    """Drop ANSI colour escape sequences captured from stdout."""
    return _ANSI_RE.sub("", text or "")


# ----------------------------------------------------------------------
# Headless SCP11Console builder + stdout capture
# ----------------------------------------------------------------------


class _FakeClient:
    """Lightweight stand-in for ``SCP11.<package>.main.SGP22Client``.

    The GUI needs the same provider and transport factory hooks as the CLI
    client so the console's command-session policy can rebuild card
    transport between flows.
    """

    __slots__ = (
        "_build_apdu_channel",
        "_build_profile_provider",
        "apdu_channel",
        "cfg",
        "orchestrator",
        "profile_provider",
    )

    def __init__(
        self,
        cfg: Any,
        apdu_channel: Any,
        orchestrator: Any,
        profile_provider: Any,
        build_apdu_channel: Callable[[Any], Any],
        build_profile_provider: Callable[[Any], Any],
    ) -> None:
        self._build_apdu_channel = build_apdu_channel
        self._build_profile_provider = build_profile_provider
        self.cfg = cfg
        self.apdu_channel = apdu_channel
        self.profile_provider = profile_provider
        self.orchestrator = orchestrator


def _build_console(reader_index: int, reader_name: str = "") -> tuple[Any, Any]:
    """Instantiate a headless ``SCP11Console`` bound to a fresh channel.

    Returns ``(console, channel)``; caller must close the channel. The
    console is never driven through ``run()`` / ``run_commands()``. Registered
    stream actions still use ``_execute_command`` so the shell and GUI share
    the same command-session policy.
    """
    SGPConfig = getattr(_provider_module("config"), "SGPConfig")
    SCP11Console = getattr(_provider_module("console"), "SCP11Console")
    build_profile_provider = getattr(_provider_module("factory"), "build_profile_provider")
    SGP22Orchestrator = getattr(_provider_module("orchestrator"), "SGP22Orchestrator")

    base_cfg = SGPConfig()
    cfg = replace(base_cfg, READER_INDEX=int(reader_index), READER_NAME=str(reader_name or ""))
    channel = _build_apdu_channel(int(reader_index), reader_name)
    profile_provider = build_profile_provider(cfg)
    orchestrator = SGP22Orchestrator(
        cfg=cfg,
        apdu_channel=channel,
        profile_provider=profile_provider,
    )
    fake = _FakeClient(
        cfg=cfg,
        apdu_channel=channel,
        orchestrator=orchestrator,
        profile_provider=profile_provider,
        build_apdu_channel=lambda active_cfg: _build_apdu_channel(
            active_cfg.READER_INDEX, getattr(active_cfg, "READER_NAME", "")
        ),
        build_profile_provider=build_profile_provider,
    )
    console = SCP11Console(fake)
    return console, channel


def _capture_stdout(
    callable_: Callable[..., Any],
    *args: Any,
    **kwargs: Any,
) -> tuple[Any, str]:
    """Run ``callable_(*args, **kwargs)`` with stdout+stderr captured.

    Returns ``(result, trace_text)`` with ANSI stripped. Exceptions
    propagate -- the caller decides how to surface them in the response.
    """
    sink = live_trace_sink()
    with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
        result = callable_(*args, **kwargs)
    return result, _strip_ansi(sink.getvalue())


def _run_console_handler(
    reader_index: int,
    handler_name: str,
    argument: str = "",
    *,
    connect_first: bool = True,
    reader_name: str = "",
) -> tuple[Any, str, str]:
    """Construct a per-call console, invoke ``handler_name``, tear down.

    Returns ``(result, trace, reader_label)``. ``reader_label`` is a
    display-ready string ("(default)" when no reader was picked).
    """
    console, channel = _build_console(int(reader_index), reader_name)
    try:
        if connect_first:
            try:
                console.orchestrator._phase_connect()
            except Exception:
                # Let the handler's own error path surface a descriptive
                # message; we deliberately do not double-report here.
                pass
        handler = getattr(console, handler_name)
        result, trace = _capture_stdout(handler, argument)
    finally:
        _close_apdu_channel(channel)
    return result, trace, "(default)"


def _run_console_callable(
    reader_index: int,
    work: Callable[[Any], Any],
    *,
    connect_first: bool = True,
    reader_name: str = "",
) -> tuple[Any, str]:
    """Run ``work(console)`` inside a captured-stdout context.

    Hands the caller full access to the console (useful when they need
    to invoke several helpers or inspect state post-call) without
    forcing everyone through ``_run_console_handler``.
    """
    console, channel = _build_console(int(reader_index), reader_name)
    try:
        if connect_first:
            try:
                console.orchestrator._phase_connect()
            except Exception:
                pass
        result, trace = _capture_stdout(work, console)
    finally:
        _close_apdu_channel(channel)
    return result, trace


# ----------------------------------------------------------------------
# Log-stream helpers (async tee for WS dispatchers)
# ----------------------------------------------------------------------


def _infer_level(line: str) -> str:
    """Best-effort log-level mapping for captured console output."""
    lowered = line.lower()
    if "[-]" in line or "error" in lowered or "failed" in lowered:
        return "error"
    if "warn" in lowered or "[!]" in line[:6]:
        return "warn"
    if "[+]" in line or "ok" in lowered or "\u2713" in line:
        return "info"
    return "info"


def _is_failure_line(line: str) -> bool:
    """A console line that reports a failed command: ``[-] ...`` or ``[!] ... failed``.

    The rule a batch of the eSIM Management console applies to a command
    that runs until stopped; both read it from ``yggdrasim_common.batch_outcome``.
    """
    from yggdrasim_common.batch_outcome import is_stream_failure_line

    return is_stream_failure_line(line)


class _CapturingStream(io.TextIOBase):
    """Line-buffered text sink that forwards every ``\\n``-terminated
    chunk to ``post(level, message)`` on the caller's loop.

    ``\\r``-style progress redraws are absorbed so we never flood the
    stream socket with per-keystroke events.
    """

    def __init__(self, post: Callable[..., None], *, terminal: bool = False) -> None:
        super().__init__()
        self._post = post
        self._buffer = ""
        # Terminal mode: the stream answers as a terminal, so the command
        # colours its output as it does in a shell, and every line goes out
        # as printed -- blank ones too, with its colour roles
        # (``cli_spans.line_spans``) and never as an error level the page
        # would hide.
        self._terminal = bool(terminal)

    def isatty(self) -> bool:
        return self._terminal

    def _emit(self, line: str) -> None:
        if self._terminal:
            from yggdrasim_common.gui_server.cli_spans import line_spans, plain_text

            spans = line_spans(line)
            self._post("info", plain_text(spans), spans=spans)
            return
        line = _ANSI_RE.sub("", line)
        if len(line) == 0:
            return
        self._post(_infer_level(line), line)

    def write(self, data: str) -> int:  # type: ignore[override]
        """Serialise and write the SCP11-live action result to the response stream."""
        self._buffer += data
        while "\n" in self._buffer:
            line, _, rest = self._buffer.partition("\n")
            self._buffer = rest
            self._emit(line)
        return len(data)

    def flush(self) -> None:  # type: ignore[override]
        if len(self._buffer) > 0:
            line = self._buffer
            self._buffer = ""
            if len(_ANSI_RE.sub("", line)) > 0:
                self._emit(line)


async def _stream_console(
    reader_index: int,
    handler_name: str,
    argument: str = "",
    *,
    connect_first: bool = True,
    command_name: Optional[str] = None,
    start_message: Optional[str] = None,
    done_message: str = "complete.",
    cancel_event: Optional[threading.Event] = None,
    reader_name: str = "",
    succeeded: Optional[Callable[[Any], bool]] = None,
    terminal: bool = False,
    settle_seconds: float = 0.0,
) -> AsyncIterator[dict[str, Any]]:
    """Async-generator tee: run a console command in a background thread
    and yield every captured stdout line as a stream event.

    ``terminal`` streams the command's output as a shell shows it: each
    printed line, blank ones included, with its colour roles in ``spans``
    (see ``_CapturingStream``); the page renders those as a terminal block.

    The event contract matches the generic ``/api/actions/{id}/stream``
    route: each yielded dict has at least ``level`` + ``message``. A
    terminal ``level="done"`` event is always emitted (on error too).
    ``succeeded``, when given, reads the console after the handler returns
    and sets that event's ``ok``; without it a handler that returns is ok
    unless it printed a failure line (``_is_failure_line``: the console
    catches a failed flow and reports it as ``[!] ... failed: ...``).

    ``cancel_event`` is the run's stop flag. It is published on the
    console with :func:`yggdrasim_common.cancellation.attach_cancel_event`
    so a command that loops -- an eIM poll cadence, say -- can end at its
    next checkpoint. Commands that never check the flag
    keep running in their daemon worker; the stream still closes, so the
    GUI stops waiting on a run the operator has already abandoned, and
    whatever such a command reports once the loop has closed is dropped.

    ``settle_seconds`` is for a command that does honour the flag and holds
    something others wait for (a listener its reader): after a stop request
    the stream goes on reading for that long, so the command's own last
    lines arrive, and it ends only once the worker has closed the card
    channel. The reader claim the route holds for the stream is therefore
    not given back while the command still has the card.
    """
    loop = asyncio.get_running_loop()
    queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue()

    failures = [0]

    def _post(level: str, message: str, **extra: Any) -> None:
        if _is_failure_line(message):
            failures[0] += 1
        event: dict[str, Any] = {"level": level, "message": message}
        if len(extra) > 0:
            event.update(extra)
        try:
            loop.call_soon_threadsafe(queue.put_nowait, event)
        except RuntimeError:
            # The loop has closed: the stream ended before the command did
            # (a stopped run whose command ignores the flag) and nothing
            # reads the queue. Drop the event, as apdu_recorder does for a
            # closed subscriber loop, rather than end the worker on a
            # traceback.
            return

    def _worker() -> None:
        if terminal:
            # The shell's own output, not the page's one-line-per-command trace.
            from ..live_trace import shell_output

            with shell_output():
                _run_command()
            return
        _run_command()

    def _run_command() -> None:
        console: Any = None
        channel: Any = None
        try:
            console, channel = _build_console(int(reader_index), reader_name)
        except Exception as error:
            _post("error", f"reader bind failed: {type(error).__name__}: {error}")
            _post("done", done_message, ok=False)
            return
        attach_cancel_event(console, cancel_event)
        try:
            command = str(command_name or "").strip().upper()
            use_command_policy = False
            if len(command) > 0:
                try:
                    use_command_policy = command in getattr(console, "_commands", {})
                except Exception:
                    use_command_policy = False
            if connect_first and use_command_policy is False:
                try:
                    with contextlib.redirect_stdout(_CapturingStream(_post)), \
                         contextlib.redirect_stderr(_CapturingStream(_post)):
                        console.orchestrator._phase_connect()
                except Exception as error:
                    _post("error", f"connect failed: {type(error).__name__}: {error}")
                    _post("done", done_message, ok=False)
                    return
            stream_stdout = _CapturingStream(_post, terminal=terminal)
            stream_stderr = _CapturingStream(_post, terminal=terminal)
            try:
                with contextlib.redirect_stdout(stream_stdout), \
                     contextlib.redirect_stderr(stream_stderr):
                    if use_command_policy:
                        console._execute_command(command, argument)
                    else:
                        handler = getattr(console, handler_name)
                        handler(argument)
                stream_stdout.flush()
                stream_stderr.flush()
            except Exception as error:
                _post("error", f"{type(error).__name__}: {error}")
                for trace_line in traceback.format_exc().splitlines():
                    _post("error", trace_line)
                _post("done", done_message, ok=False)
                return
            _post("done", done_message,
                  ok=failures[0] == 0 if succeeded is None else bool(succeeded(console)))
        finally:
            try:
                _close_apdu_channel(channel)
            except Exception:
                pass

    if start_message is not None and len(start_message) > 0:
        yield {"level": "info", "message": start_message}

    thread = threading.Thread(
        target=_worker,
        name=f"scp11_live-stream-{handler_name}",
        daemon=True,
    )
    thread.start()

    settle = max(0.0, float(settle_seconds))
    stop_seen_at: Optional[float] = None
    while True:
        try:
            event = await asyncio.wait_for(queue.get(), timeout=_CANCEL_POLL_SECONDS)
        except asyncio.TimeoutError:
            if cancel_event is None or not cancel_event.is_set():
                continue
            if stop_seen_at is None:
                stop_seen_at = time.monotonic()
                yield {
                    "level": "warn",
                    "message": (
                        "cancel requested; the command stops at its next "
                        "checkpoint."
                    ),
                }
            if time.monotonic() - stop_seen_at < settle:
                continue
            yield {
                "level": "done",
                "message": done_message,
                "ok": False,
                "cancelled": True,
            }
            return
        if settle > 0 and event.get("level") == "done" and cancel_event is not None and cancel_event.is_set():
            # The command ended because it was asked to; its own verdict on the run stays in ``ok``.
            event = {**event, "cancelled": True}
        yield event
        if event.get("level") == "done":
            break
    if settle > 0:
        # The worker closes the card channel after its last event.
        await asyncio.to_thread(thread.join, settle)


# ----------------------------------------------------------------------
# Destructive-action confirm guard
# ----------------------------------------------------------------------


# Cadence for noticing a stop request while the worker thread is busy.
# Short enough that Stop feels immediate, long enough not to spin.
_CANCEL_POLL_SECONDS = 0.25


def _cancel_event_from(ctx: Any) -> Optional[threading.Event]:
    """Read the run's stop flag off an :class:`ActionContext`."""
    extras = getattr(ctx, "extras", None)
    if not isinstance(extras, dict):
        return None
    event = extras.get("cancel_event")
    if isinstance(event, threading.Event):
        return event
    return None


_CONFIRM_ERROR = (
    "destructive action: tick the 'I understand this modifies the card "
    "or persistent config' checkbox to confirm before running."
)


def _require_confirm(confirm: Any) -> None:
    """Raise ``ValueError`` if the per-call confirm checkbox is not set.

    Kept as a plain function (rather than a per-action env flag) so the
    gate is visible in the action form and never appears in the env
    config panel.
    """
    if not bool(confirm):
        raise ValueError(_CONFIRM_ERROR)


def _confirm_field(
    *,
    label: str = "I understand this modifies the card or persistent config",
    help_text: str = (
        "Required: must be ticked for the dispatcher to run. Not stored "
        "in any environment flag."
    ),
) -> ActionField:
    """Standard destructive-action confirm checkbox factory."""
    return ActionField(
        name="confirm",
        label=label,
        kind="bool",
        required=False,
        default=False,
        help=help_text,
    )


def _reader_input_field() -> ActionField:
    """Shared 'Reader' field factory for every card-touching action."""
    return ActionField(
        name="reader",
        label="Reader",
        kind="reader",
        required=False,
        default="",
        help="PC/SC reader name (leave empty for the first reader).",
    )


# ----------------------------------------------------------------------
# Tranche 1 -- read-only expansion (direct orchestrator / console reads)
# ----------------------------------------------------------------------


def _orchestrator_store_data(
    reader_index: int,
    payload_hex: str,
    log_name: str,
    reader_name: str = "",
) -> tuple[bytes, str]:
    """Run a single ES10b GET with a captured-stdout trace.

    Returns ``(response_bytes, trace_text)``. Raises on transport errors
    (same as the orchestrator primitive).
    """
    orchestrator, channel, _cfg = _make_orchestrator(int(reader_index), reader_name)
    trace_sink = live_trace_sink()
    try:
        with contextlib.redirect_stdout(trace_sink), contextlib.redirect_stderr(trace_sink):
            orchestrator._phase_connect()
            raw = orchestrator._send_es10b_store_data(
                bytes.fromhex(payload_hex),
                log_name,
            )
    finally:
        _close_apdu_channel(channel)
    return raw, _strip_ansi(trace_sink.getvalue())


def _reader_label(reader_name: str) -> str:
    if len(str(reader_name or "").strip()) == 0:
        return "(default)"
    return str(reader_name)


def _dispatch_get_euicc_info1(
    ctx: ActionContext,
    *,
    reader: Any = None,
) -> dict[str, Any]:
    """Fetch ``EuiccInfo1`` (``BF2000``) and return decoded key-value lines."""
    reader_name = str(reader or "")
    reader_index = _resolve_reader_index(reader_name)
    raw_hex = ""
    detail_lines: list[dict[str, Any]] = []
    trace_parts: list[str] = []
    note_parts: list[str] = []
    try:
        raw, trace = _orchestrator_store_data(
            reader_index, "BF2000", "GUI: GetEuiccInfo1",
            reader_name=reader_name,
        )
        raw_hex = raw.hex().upper()
        trace_parts.append(trace)
        if len(raw) > 0:
            detail_lines = _build_euicc_info1_lines(raw)
    except Exception as error:  # noqa: BLE001
        note_parts.append(f"{type(error).__name__}: {error}")

    return {
        "reader_index": reader_index,
        "reader_name": _reader_label(reader_name),
        "detail_lines": detail_lines,
        "validation_lines": [],
        "input_length": len(bytes.fromhex(raw_hex)) if raw_hex else 0,
        "raw_hex": raw_hex,
        "note": "; ".join(note_parts) if note_parts else "ok",
        "trace": "".join(trace_parts),
    }


def _dispatch_get_rat(
    ctx: ActionContext,
    *,
    reader: Any = None,
) -> dict[str, Any]:
    """Fetch ``RulesAuthorisationTable`` (``BF4300``) and return decoded key-value lines."""
    reader_name = str(reader or "")
    reader_index = _resolve_reader_index(reader_name)
    raw_hex = ""
    detail_lines: list[dict[str, Any]] = []
    trace = ""
    note_parts: list[str] = []
    try:
        raw, trace = _orchestrator_store_data(
            reader_index, "BF4300", "GUI: GetRAT",
            reader_name=reader_name,
        )
        raw_hex = raw.hex().upper()
        if len(raw) > 0:
            detail_lines = _build_rat_lines(raw)
    except Exception as error:  # noqa: BLE001
        note_parts.append(f"{type(error).__name__}: {error}")

    return {
        "reader_index": reader_index,
        "reader_name": _reader_label(reader_name),
        "detail_lines": detail_lines,
        "validation_lines": [],
        "input_length": len(bytes.fromhex(raw_hex)) if raw_hex else 0,
        "raw_hex": raw_hex,
        "note": "; ".join(note_parts) if note_parts else "ok",
        "trace": trace,
    }


def _dispatch_get_certs(
    ctx: ActionContext,
    *,
    reader: Any = None,
) -> dict[str, Any]:
    """Fetch the eUICC ``GetCerts`` map (``BF5600``) and return decoded key-value lines."""
    reader_name = str(reader or "")
    reader_index = _resolve_reader_index(reader_name)
    raw_hex = ""
    detail_lines: list[dict[str, Any]] = []
    trace = ""
    note_parts: list[str] = []
    try:
        raw, trace = _orchestrator_store_data(
            reader_index, "BF5600", "GUI: GetCerts",
            reader_name=reader_name,
        )
        raw_hex = raw.hex().upper()
        if len(raw) > 0:
            detail_lines = _build_certs_lines(raw)
    except Exception as error:  # noqa: BLE001
        note_parts.append(f"{type(error).__name__}: {error}")

    return {
        "reader_index": reader_index,
        "reader_name": _reader_label(reader_name),
        "detail_lines": detail_lines,
        "validation_lines": [],
        "input_length": len(bytes.fromhex(raw_hex)) if raw_hex else 0,
        "raw_hex": raw_hex,
        "note": "; ".join(note_parts) if note_parts else "ok",
        "trace": trace,
    }


def _dispatch_get_eim_config(
    ctx: ActionContext,
    *,
    reader: Any = None,
) -> dict[str, Any]:
    """Fetch ``GetEimConfigurationData`` (``BF5500``) and return decoded key-value lines."""
    reader_name = str(reader or "")
    reader_index = _resolve_reader_index(reader_name)
    raw_hex = ""
    detail_lines: list[dict[str, Any]] = []
    trace = ""
    note_parts: list[str] = []
    try:
        raw, trace = _orchestrator_store_data(
            reader_index, "BF5500", "GUI: GetEimConfigurationData",
            reader_name=reader_name,
        )
        raw_hex = raw.hex().upper()
        if len(raw) > 0:
            detail_lines = _build_eim_config_lines(raw)
    except Exception as error:  # noqa: BLE001
        note_parts.append(f"{type(error).__name__}: {error}")

    return {
        "reader_index": reader_index,
        "reader_name": _reader_label(reader_name),
        "detail_lines": detail_lines,
        "validation_lines": [],
        "input_length": len(bytes.fromhex(raw_hex)) if raw_hex else 0,
        "raw_hex": raw_hex,
        "note": "; ".join(note_parts) if note_parts else "ok",
        "trace": trace,
    }


def _dispatch_aids(ctx: ActionContext) -> dict[str, Any]:
    """Return the local AID alias registry (no card required)."""
    try:
        from SCP03.config import Config as SCP03Config
    except ImportError:  # pragma: no cover -- defensive
        SCP03Config = None  # type: ignore[assignment]

    path = ""
    try:
        path = getattr(SCP03Config, "AID_FILE", "") if SCP03Config is not None else ""
    except Exception:  # noqa: BLE001
        path = ""

    rows: list[dict[str, str]] = []
    note_parts: list[str] = []
    if len(path) > 0:
        try:
            with open(path, "r", encoding="utf-8") as handle:
                for raw_line in handle:
                    line = raw_line.strip()
                    if len(line) == 0 or line.startswith("#"):
                        continue
                    parts = line.split(maxsplit=1)
                    aid = parts[0].strip().upper()
                    alias = parts[1].strip() if len(parts) > 1 else ""
                    if len(aid) == 0:
                        continue
                    rows.append({"aid": aid, "alias": alias})
        except FileNotFoundError:
            note_parts.append(f"aid.txt not found at {path}")
        except Exception as error:  # noqa: BLE001
            note_parts.append(f"{type(error).__name__}: {error}")
    else:
        note_parts.append("no AID alias registry configured")

    return {
        "path": path,
        "count": len(rows),
        "rows": rows,
        "note": "; ".join(note_parts) if note_parts else "ok",
    }


def _dispatch_status(
    ctx: ActionContext,
    *,
    reader: Any = None,
) -> dict[str, Any]:
    """Compact 'configured-data' snapshot: EID + default SM-DP+ + root SM-DS."""
    reader_name = str(reader or "")
    reader_index = _resolve_reader_index(reader_name)
    eid = ""
    lines: list[dict[str, str]] = []
    note_parts: list[str] = []

    orchestrator, channel, _cfg = _make_orchestrator(reader_index, reader_name)
    trace_sink = live_trace_sink()
    try:
        with contextlib.redirect_stdout(trace_sink), contextlib.redirect_stderr(trace_sink):
            # The connect phase first: the EID is an ES10 read on the ISD-R,
            # and a card session takes the IPAd declaration only before its
            # first application selection (TS 102 221 v18.4 §11.1.19.2.4).
            connected = False
            try:
                orchestrator._phase_connect()
                connected = True
            except Exception as error:  # noqa: BLE001
                note_parts.append(f"connect phase failed: {type(error).__name__}: {error}")
            try:
                eid = str(orchestrator._read_card_eid(reselect_isdr=True) or "").strip()
            except Exception as error:  # noqa: BLE001
                note_parts.append(f"EID read failed: {type(error).__name__}: {error}")
            try:
                if connected is False:
                    orchestrator._phase_connect()
                raw = orchestrator._send_es10b_store_data(
                    bytes.fromhex("BF3C00"),
                    "GUI: GetEuiccConfiguredData",
                )
                parsed = _tlv_parse(raw)
                configured = _tlv_first(parsed, 0xBF3C)
                if isinstance(configured, dict):
                    smdp_bytes = _tlv_first(configured, 0x80)
                    smds_bytes = _tlv_first(configured, 0x81)
                    if isinstance(smdp_bytes, (bytes, bytearray)):
                        lines.append({
                            "label": "Default SM-DP+",
                            "value": bytes(smdp_bytes).decode("utf-8", "ignore").strip(),
                            "indent": 0,
                        })
                    else:
                        lines.append({"label": "Default SM-DP+", "value": "(not set)", "indent": 0})
                    if isinstance(smds_bytes, (bytes, bytearray)):
                        lines.append({
                            "label": "Root SM-DS",
                            "value": bytes(smds_bytes).decode("utf-8", "ignore").strip(),
                            "indent": 0,
                        })
                    else:
                        lines.append({"label": "Root SM-DS", "value": "(not set)", "indent": 0})
            except Exception as error:  # noqa: BLE001
                note_parts.append(f"configured-data read failed: {type(error).__name__}: {error}")
    finally:
        _close_apdu_channel(channel)

    lines.insert(0, {"label": "EID", "value": eid or "(unavailable)", "indent": 0})
    lines.insert(1, {"label": "Reader", "value": _reader_label(reader_name), "indent": 0})

    return {
        "reader_index": reader_index,
        "reader_name": _reader_label(reader_name),
        "eid": eid,
        "detail_lines": lines,
        "validation_lines": [],
        "input_length": 0,
        "note": "; ".join(note_parts) if note_parts else "ok",
        "trace": _strip_ansi(trace_sink.getvalue()),
    }


def _card_snapshot_payload(snapshot: Any) -> dict[str, Any]:
    profiles: list[dict[str, Any]] = []
    for row in getattr(snapshot, "profiles", []) or []:
        profiles.append({
            "iccid": getattr(row, "iccid", ""),
            "aid": getattr(row, "aid", ""),
            "state": getattr(row, "state", ""),
            "profile_class": getattr(row, "profile_class", ""),
            "nickname": getattr(row, "nickname", ""),
            # SGP.32 v1.3 §4.4 fallbackAttribute ('9F26') and fallbackAllowed
            # ('9F67'), as the console resolved them: None when the eUICC was
            # not asked for the tag (it refused the tag list).
            "fallback_attribute": getattr(row, "fallback", None),
            "fallback_allowed": getattr(row, "fallback_allowed", None),
        })
    return {
        "eid": getattr(snapshot, "eid", ""),
        "issuer_number": getattr(snapshot, "issuer_number", ""),
        "issuer_name": getattr(snapshot, "issuer_name", ""),
        "profiles": profiles,
        "notification_count": int(getattr(snapshot, "notification_count", 0) or 0),
        "euicc_info2_summary": dict(getattr(snapshot, "euicc_info2_summary", {}) or {}),
        "eim_summary": dict(getattr(snapshot, "eim_summary", {}) or {}),
        "configured_decoded": dict(getattr(snapshot, "configured_decoded", {}) or {}),
    }


def _dispatch_scan(
    ctx: ActionContext,
    *,
    reader: Any = None,
) -> dict[str, Any]:
    """Mimic the shell ``SCAN`` pinned-snapshot summary (compact)."""
    reader_name = str(reader or "")
    reader_index = _resolve_reader_index(reader_name)

    def _work(console: Any) -> dict[str, Any]:
        return _card_snapshot_payload(console._collect_start_snapshot())

    note_parts: list[str] = []
    result: dict[str, Any] = {}
    trace = ""
    try:
        result, trace = _run_console_callable(reader_index, _work, connect_first=False, reader_name=reader_name)
    except Exception as error:  # noqa: BLE001
        note_parts.append(f"{type(error).__name__}: {error}")

    return {
        "reader_index": reader_index,
        "reader_name": _reader_label(reader_name),
        "snapshot": result or {},
        "note": "; ".join(note_parts) if note_parts else "ok",
        "trace": trace,
    }


def _profile_metadata_view_to_dict(entry: Any) -> dict[str, Any]:
    """Normalise a ``ProfileMetadataView`` dataclass to a plain dict."""
    extra_pairs: list[dict[str, str]] = []
    for pair in getattr(entry, "additional_fields", []) or []:
        try:
            label, value = pair
        except Exception:  # noqa: BLE001
            continue
        extra_pairs.append({"label": str(label), "value": str(value)})
    return {
        "iccid": str(getattr(entry, "iccid", "") or ""),
        "aid": str(getattr(entry, "aid", "") or ""),
        "state": str(getattr(entry, "state", "") or ""),
        "profile_class": str(getattr(entry, "profile_class", "") or ""),
        "nickname": str(getattr(entry, "nickname", "") or ""),
        "service_provider": str(getattr(entry, "service_provider", "") or ""),
        "profile_name": str(getattr(entry, "profile_name", "") or ""),
        "profile_policy_rules_hex": str(getattr(entry, "profile_policy_rules_hex", "") or ""),
        "additional_fields": extra_pairs,
    }


def _dispatch_read_metadata(
    ctx: ActionContext,
    *,
    reader: Any = None,
) -> dict[str, Any]:
    """Collect ``ProfileMetadataView`` rows for every on-card profile."""
    reader_name = str(reader or "")
    reader_index = _resolve_reader_index(reader_name)

    def _work(console: Any) -> list[dict[str, Any]]:
        entries = console._collect_profile_metadata() or []
        return [_profile_metadata_view_to_dict(entry) for entry in entries]

    note_parts: list[str] = []
    rows: list[dict[str, Any]] = []
    trace = ""
    try:
        rows, trace = _run_console_callable(reader_index, _work, reader_name=reader_name)
    except Exception as error:  # noqa: BLE001
        note_parts.append(f"{type(error).__name__}: {error}")

    return {
        "reader_index": reader_index,
        "reader_name": _reader_label(reader_name),
        "count": len(rows),
        "rows": rows,
        "note": "; ".join(note_parts) if note_parts else "ok",
        "trace": trace,
    }


def _dispatch_get_metadata(
    ctx: ActionContext,
    *,
    reader: Any = None,
    target: Any = None,
) -> dict[str, Any]:
    """Return profile metadata for all profiles or one selected profile."""
    identifier = str(target or "").strip()
    if identifier.lower() in ("", "all", "*"):
        result = _dispatch_read_metadata(ctx, reader=reader)
        return {
            **result,
            "mode": "all",
            "target": "ALL",
            "found": bool(result.get("rows")),
            "metadata": {},
        }

    reader_name = str(reader or "")
    reader_index = _resolve_reader_index(reader_name)

    def _work(console: Any) -> Optional[dict[str, Any]]:
        metadata = console._find_profile_metadata(identifier)
        if metadata is None:
            return None
        return _profile_metadata_view_to_dict(metadata)

    note_parts: list[str] = []
    view: Optional[dict[str, Any]] = None
    trace = ""
    try:
        view, trace = _run_console_callable(reader_index, _work, reader_name=reader_name)
    except Exception as error:  # noqa: BLE001
        note_parts.append(f"{type(error).__name__}: {error}")

    found = view is not None
    return {
        "reader_index": reader_index,
        "reader_name": _reader_label(reader_name),
        "mode": "single",
        "target": identifier,
        "found": found,
        "metadata": view or {},
        "note": (
            "; ".join(note_parts)
            if note_parts
            else ("ok" if found else "profile not found")
        ),
        "trace": trace,
    }


def _dispatch_get_pol(
    ctx: ActionContext,
    *,
    reader: Any = None,
    target: Any = None,
) -> dict[str, Any]:
    """Return Profile Policy Rules hex + decoded names for one profile."""
    identifier = str(target or "").strip()
    if len(identifier) == 0:
        raise ValueError("target is required (ICCID, AID, or alias).")

    reader_name = str(reader or "")
    reader_index = _resolve_reader_index(reader_name)

    def _work(console: Any) -> dict[str, Any]:
        metadata = console._find_profile_metadata(identifier)
        if metadata is None:
            return {"found": False}
        ppr_hex = str(getattr(metadata, "profile_policy_rules_hex", "") or "")
        decoded = ""
        if len(ppr_hex) > 0:
            try:
                decoded = console._decode_ppr_ids(ppr_hex)
            except Exception as error:  # noqa: BLE001
                decoded = f"decode failed: {error}"
        return {
            "found": True,
            "iccid": str(getattr(metadata, "iccid", "") or ""),
            "aid": str(getattr(metadata, "aid", "") or ""),
            "ppr_hex": ppr_hex,
            "ppr_decoded": decoded,
        }

    note_parts: list[str] = []
    data: dict[str, Any] = {"found": False}
    trace = ""
    try:
        data, trace = _run_console_callable(reader_index, _work, reader_name=reader_name)
    except Exception as error:  # noqa: BLE001
        note_parts.append(f"{type(error).__name__}: {error}")

    detail_lines: list[dict[str, Any]] = []
    if data.get("found"):
        detail_lines.append({"label": "ICCID", "value": str(data.get("iccid") or ""), "indent": 0})
        detail_lines.append({"label": "AID", "value": str(data.get("aid") or ""), "indent": 0})
        detail_lines.append({"label": "PPR Raw", "value": str(data.get("ppr_hex") or "(not present)"), "indent": 0})
        detail_lines.append({"label": "PPR Decoded", "value": str(data.get("ppr_decoded") or "none"), "indent": 0})
    else:
        detail_lines.append({"label": "Target", "value": identifier, "indent": 0})
        detail_lines.append({"label": "Result", "value": "profile not found", "indent": 0})

    return {
        "reader_index": reader_index,
        "reader_name": _reader_label(reader_name),
        "target": identifier,
        "detail_lines": detail_lines,
        "validation_lines": [],
        "input_length": 0,
        "note": "; ".join(note_parts) if note_parts else ("ok" if data.get("found") else "profile not found"),
        "trace": trace,
    }


def _dispatch_get_all_data(
    ctx: ActionContext,
    *,
    reader: Any = None,
) -> dict[str, Any]:
    """Run the consolidated discovery suite (captured-stdout report)."""
    reader_name = str(reader or "")
    reader_index = _resolve_reader_index(reader_name)
    note_parts: list[str] = []
    report = ""
    snapshot: dict[str, Any] = {}

    def _capture_step(callable_: Callable[..., Any], *args: Any) -> tuple[Any, str, str]:
        sink = live_trace_sink()
        try:
            with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
                result = callable_(*args)
            return result, _strip_ansi(sink.getvalue()), ""
        except Exception as error:  # noqa: BLE001
            return None, _strip_ansi(sink.getvalue()), f"{type(error).__name__}: {error}"

    def _work(console: Any) -> dict[str, Any]:
        _, action_report, action_error = _capture_step(console._cmd_get_all_data, "")
        collected_snapshot: dict[str, Any] = {}
        snapshot_obj, _, snapshot_error = _capture_step(console._collect_start_snapshot)
        if snapshot_obj is not None:
            collected_snapshot = _card_snapshot_payload(snapshot_obj)
        return {
            "report": action_report,
            "snapshot": collected_snapshot,
            "errors": [err for err in (action_error, snapshot_error) if err],
        }

    try:
        result, trace = _run_console_callable(reader_index, _work, connect_first=True, reader_name=reader_name)
        report = str(result.get("report", "") if isinstance(result, dict) else "")
        snapshot = dict(result.get("snapshot", {}) if isinstance(result, dict) else {})
        if isinstance(result, dict):
            note_parts.extend(str(err) for err in result.get("errors", []) if err)
        if trace.strip():
            report = (report.rstrip() + "\n" + trace.strip()).strip()
    except Exception as error:  # noqa: BLE001
        note_parts.append(f"{type(error).__name__}: {error}")

    return {
        "reader_index": reader_index,
        "reader_name": _reader_label(reader_name),
        "snapshot": snapshot,
        "report": report,
        "note": "; ".join(note_parts) if note_parts else "ok",
    }


def _dispatch_get_es9(ctx: ActionContext) -> dict[str, Any]:
    """Return the ES9 cfg view for the eSIM management relay."""
    SGPConfig = None  # type: ignore[assignment]
    try:
        SGPConfig = getattr(_provider_module("config"), "SGPConfig")
    except Exception:  # pragma: no cover -- config module missing / bad
        SGPConfig = None  # type: ignore[assignment]

    cfg = SGPConfig() if SGPConfig is not None else None
    detail_lines = [
        {
            "label": "ES9 Base URL",
            "value": str(getattr(cfg, "ES9_BASE_URL", "") or "(unset)"),
            "indent": 0,
        },
        {
            "label": "ES9 TLS Verification",
            "value": "ON" if bool(getattr(cfg, "ES9_VERIFY_TLS", False)) else "OFF",
            "indent": 0,
        },
        {
            "label": "ES9 CA Bundle",
            "value": str(getattr(cfg, "ES9_CA_BUNDLE_PATH", "") or "(system trust)"),
            "indent": 0,
        },
        {
            "label": "Default SM-DP+ (cfg)",
            "value": str(getattr(cfg, "RSP_SERVER_URL", "") or "(unset)"),
            "indent": 0,
        },
    ]
    return {
        "detail_lines": detail_lines,
        "validation_lines": [],
        "input_length": 0,
        "note": "ok" if cfg is not None else "SCP11.live.config unavailable",
    }


def _dispatch_es9_cert_info(ctx: ActionContext) -> dict[str, Any]:
    """Probe the ES9 endpoint TLS chain (captured-stdout report)."""

    def _work(console: Any) -> None:
        console._print_es9_cert_info()

    note_parts: list[str] = []
    trace = ""
    try:
        _, trace = _run_console_callable(0, _work, connect_first=False)
    except Exception as error:  # noqa: BLE001
        note_parts.append(f"{type(error).__name__}: {error}")

    return {
        "report": trace,
        "note": "; ".join(note_parts) if note_parts else "ok",
    }


# ----------------------------------------------------------------------
# Tranche 2 -- config writes (require confirm checkbox)
# ----------------------------------------------------------------------


def _dispatch_set_smdp(
    ctx: ActionContext,
    *,
    reader: Any = None,
    address: Any = None,
    confirm: Any = None,
) -> dict[str, Any]:
    """Push a new default SM-DP+ address to the card / inventory."""
    _require_confirm(confirm)
    value = str(address or "").strip()
    if len(value) == 0:
        raise ValueError("address is required.")
    reader_name = str(reader or "")
    reader_index = _resolve_reader_index(reader_name)

    def _work(console: Any) -> str:
        console._set_smdp_address(value)
        return str(console.current_smdp_address or "")

    try:
        applied, trace = _run_console_callable(reader_index, _work, connect_first=False, reader_name=reader_name)
    except Exception as error:  # noqa: BLE001
        return {
            "reader_index": reader_index,
            "reader_name": _reader_label(reader_name),
            "ok": False,
            "note": f"{type(error).__name__}: {error}",
            "trace": "",
        }

    return {
        "reader_index": reader_index,
        "reader_name": _reader_label(reader_name),
        "address_applied": applied,
        "ok": True,
        "note": "ok",
        "trace": trace,
    }


def _dispatch_set_es9(
    ctx: ActionContext,
    *,
    url: Any = None,
    persist: Any = None,
    confirm: Any = None,
) -> dict[str, Any]:
    """Switch the active ES9 base URL (optionally persist to config.py)."""
    _require_confirm(confirm)
    text = str(url or "").strip()
    if len(text) == 0:
        raise ValueError("url is required.")
    lowered = text.lower()
    if lowered.startswith("http://") is False and lowered.startswith("https://") is False:
        raise ValueError("url must start with http:// or https://")
    persist_flag = bool(persist)

    def _work(console: Any) -> dict[str, Any]:
        ok = console._set_es9_base_url(text, source="manual")
        if ok and persist_flag:
            console._persist_es9_base_url(console.current_es9_base_url)
        return {
            "ok": bool(ok),
            "applied": str(console.current_es9_base_url or ""),
            "persisted": bool(ok and persist_flag),
        }

    try:
        result, trace = _run_console_callable(0, _work, connect_first=False)
    except Exception as error:  # noqa: BLE001
        return {
            "ok": False,
            "note": f"{type(error).__name__}: {error}",
            "trace": "",
        }

    return {
        "ok": bool(result.get("ok")),
        "applied": result.get("applied", ""),
        "persisted": bool(result.get("persisted")),
        "note": "ok" if result.get("ok") else "provider rejected ES9 base URL",
        "trace": trace,
    }


def _dispatch_set_es9_tls(
    ctx: ActionContext,
    *,
    mode: Any = None,
    persist: Any = None,
    confirm: Any = None,
) -> dict[str, Any]:
    """Toggle ES9 TLS verification (optionally persist)."""
    _require_confirm(confirm)
    raw_mode = str(mode or "").strip().lower()
    if raw_mode in ("on", "true", "1", "yes"):
        enabled = True
    elif raw_mode in ("off", "false", "0", "no"):
        enabled = False
    else:
        raise ValueError("mode must be one of: on, off.")
    persist_flag = bool(persist)

    def _work(console: Any) -> dict[str, Any]:
        ok = console._set_es9_tls_verify(enabled)
        if ok and persist_flag:
            console._persist_es9_verify_tls(console.current_es9_verify_tls)
        return {
            "ok": bool(ok),
            "enabled": bool(console.current_es9_verify_tls),
            "persisted": bool(ok and persist_flag),
        }

    try:
        result, trace = _run_console_callable(0, _work, connect_first=False)
    except Exception as error:  # noqa: BLE001
        return {
            "ok": False,
            "note": f"{type(error).__name__}: {error}",
            "trace": "",
        }

    return {
        "ok": bool(result.get("ok")),
        "enabled": bool(result.get("enabled")),
        "persisted": bool(result.get("persisted")),
        "note": "ok" if result.get("ok") else "provider rejected ES9 TLS toggle",
        "trace": trace,
    }


def _dispatch_set_es9_ca(
    ctx: ActionContext,
    *,
    path: Any = None,
    persist: Any = None,
    confirm: Any = None,
) -> dict[str, Any]:
    """Point ES9 at a specific CA bundle (``NONE`` clears to system trust)."""
    _require_confirm(confirm)
    text = str(path or "").strip()
    if text.upper() == "NONE":
        text = ""
    persist_flag = bool(persist)

    def _work(console: Any) -> dict[str, Any]:
        ok = console._set_es9_ca_bundle_path(text)
        if ok and persist_flag:
            console._persist_es9_ca_bundle_path(console.current_es9_ca_bundle_path)
        return {
            "ok": bool(ok),
            "applied": str(console.current_es9_ca_bundle_path or ""),
            "persisted": bool(ok and persist_flag),
        }

    try:
        result, trace = _run_console_callable(0, _work, connect_first=False)
    except Exception as error:  # noqa: BLE001
        return {
            "ok": False,
            "note": f"{type(error).__name__}: {error}",
            "trace": "",
        }

    return {
        "ok": bool(result.get("ok")),
        "applied": result.get("applied", ""),
        "persisted": bool(result.get("persisted")),
        "note": "ok" if result.get("ok") else "provider rejected ES9 CA bundle",
        "trace": trace,
    }


# ----------------------------------------------------------------------
# Tranche 3 -- card mutations (require confirm checkbox)
# ----------------------------------------------------------------------


def _run_guarded_console_handler(
    reader_index: int,
    handler_name: str,
    argument: str,
    reader_name: str = "",
) -> dict[str, Any]:
    """Shared skeleton for destructive console handlers.

    Always returns a dict-shape result ``{ok, note, trace}`` -- the
    dispatchers add their own extra fields on top.

    The verdict comes from the command's marker lines: a ``[-]`` line, or a
    ``[!]`` line other than a warning (``is_failure_line``, the rule a batch
    of the console applies). The Notification sync that follows a profile
    state change prints ``[*]`` lines and is reported apart, in
    ``notification_sync`` and the note: a sync that did not complete leaves
    the state change the eUICC already made a success.
    """

    def _run_handler(console: Any) -> Optional[bool]:
        getattr(console, handler_name)(argument)
        orchestrator = getattr(console, "orchestrator", None)
        return getattr(orchestrator, "_last_notification_sync_succeeded", None)

    try:
        sync_outcome, trace = _run_console_callable(
            reader_index, _run_handler, reader_name=reader_name
        )
    except Exception as error:  # noqa: BLE001
        return {
            "ok": False,
            "note": f"{type(error).__name__}: {error}",
            "trace": "",
        }
    from yggdrasim_common.batch_outcome import is_failure_line

    ok = not any(is_failure_line(line) for line in trace.splitlines())
    note = "ok" if ok else "see trace for details"
    result: dict[str, Any] = {"ok": ok, "note": note, "trace": trace}
    if sync_outcome is True:
        result["notification_sync"] = "completed"
    elif sync_outcome is False:
        result["notification_sync"] = "incomplete"
        if ok:
            result["note"] = (
                "Notification sync did not complete; the Notifications it did not "
                "deliver stay on the eUICC (see the trace)"
            )
    return result


def _dispatch_enable_profile(
    ctx: ActionContext,
    *,
    reader: Any = None,
    target: Any = None,
    confirm: Any = None,
) -> dict[str, Any]:
    _require_confirm(confirm)
    identifier = str(target or "").strip()
    if len(identifier) == 0:
        raise ValueError("target is required (ICCID, AID, or alias).")
    reader_name = str(reader or "")
    reader_index = _resolve_reader_index(reader_name)
    result = _run_guarded_console_handler(
        reader_index, "_cmd_enable_profile", identifier,
        reader_name=reader_name,
    )
    result.update({
        "reader_index": reader_index,
        "reader_name": _reader_label(reader_name),
        "target": identifier,
    })
    return result


def _dispatch_disable_profile(
    ctx: ActionContext,
    *,
    reader: Any = None,
    target: Any = None,
    confirm: Any = None,
) -> dict[str, Any]:
    _require_confirm(confirm)
    identifier = str(target or "").strip()
    if len(identifier) == 0:
        raise ValueError("target is required (ICCID, AID, or alias).")
    reader_name = str(reader or "")
    reader_index = _resolve_reader_index(reader_name)
    result = _run_guarded_console_handler(
        reader_index, "_cmd_disable_profile", identifier,
        reader_name=reader_name,
    )
    result.update({
        "reader_index": reader_index,
        "reader_name": _reader_label(reader_name),
        "target": identifier,
    })
    return result


def _dispatch_delete_profile(
    ctx: ActionContext,
    *,
    reader: Any = None,
    target: Any = None,
    confirm: Any = None,
) -> dict[str, Any]:
    _require_confirm(confirm)
    identifier = str(target or "").strip()
    if len(identifier) == 0:
        raise ValueError("target is required (ICCID, AID, or alias).")
    reader_name = str(reader or "")
    reader_index = _resolve_reader_index(reader_name)
    result = _run_guarded_console_handler(
        reader_index, "_cmd_delete_profile", identifier,
        reader_name=reader_name,
    )
    result.update({
        "reader_index": reader_index,
        "reader_name": _reader_label(reader_name),
        "target": identifier,
    })
    return result


def _dispatch_reset_card(
    ctx: ActionContext,
    *,
    reader: Any = None,
    confirm: Any = None,
) -> dict[str, Any]:
    _require_confirm(confirm)
    reader_name = str(reader or "")
    reader_index = _resolve_reader_index(reader_name)
    result = _run_guarded_console_handler(
        reader_index, "_cmd_reset", "",
        reader_name=reader_name,
    )
    result.update({
        "reader_index": reader_index,
        "reader_name": _reader_label(reader_name),
    })
    return result


def _dispatch_remove_notification(
    ctx: ActionContext,
    *,
    reader: Any = None,
    seq: Any = None,
    confirm: Any = None,
) -> dict[str, Any]:
    _require_confirm(confirm)
    try:
        seq_int = int(seq)
    except Exception as error:  # noqa: BLE001
        raise ValueError("seq must be a non-negative integer.") from error
    if seq_int < 0:
        raise ValueError("seq must be non-negative.")
    reader_name = str(reader or "")
    reader_index = _resolve_reader_index(reader_name)
    result = _run_guarded_console_handler(
        reader_index, "_cmd_remove_notification", str(seq_int),
        reader_name=reader_name,
    )
    result.update({
        "reader_index": reader_index,
        "reader_name": _reader_label(reader_name),
        "seq": seq_int,
    })
    return result


def _dispatch_clear_notifications(
    ctx: ActionContext,
    *,
    reader: Any = None,
    confirm: Any = None,
) -> dict[str, Any]:
    _require_confirm(confirm)
    reader_name = str(reader or "")
    reader_index = _resolve_reader_index(reader_name)

    def _work(console: Any) -> int:
        return int(console._clear_notifications_internal(quiet=False) or 0)

    try:
        count, trace = _run_console_callable(reader_index, _work, reader_name=reader_name)
    except Exception as error:  # noqa: BLE001
        return {
            "reader_index": reader_index,
            "reader_name": _reader_label(reader_name),
            "ok": False,
            "note": f"{type(error).__name__}: {error}",
            "cleared": 0,
            "trace": "",
        }

    return {
        "reader_index": reader_index,
        "reader_name": _reader_label(reader_name),
        "ok": True,
        "cleared": int(count),
        "note": "ok",
        "trace": trace,
    }


def _dispatch_set_pol(
    ctx: ActionContext,
    *,
    reader: Any = None,
    target: Any = None,
    pol_hex: Any = None,
    confirm: Any = None,
) -> dict[str, Any]:
    _require_confirm(confirm)
    identifier = str(target or "").strip()
    if len(identifier) == 0:
        raise ValueError("target is required (ICCID, AID, or alias).")
    payload_hex = str(pol_hex or "").strip().upper().replace(" ", "")
    if len(payload_hex) == 0:
        raise ValueError("pol_hex is required.")
    try:
        bytes.fromhex(payload_hex)
    except ValueError as error:
        raise ValueError("pol_hex must be valid hex.") from error

    reader_name = str(reader or "")
    reader_index = _resolve_reader_index(reader_name)
    argument = f"{identifier} {payload_hex}"
    result = _run_guarded_console_handler(
        reader_index, "_cmd_set_pol", argument,
        reader_name=reader_name,
    )
    result.update({
        "reader_index": reader_index,
        "reader_name": _reader_label(reader_name),
        "target": identifier,
        "pol_hex": payload_hex,
    })
    return result


def _dispatch_store_metadata(
    ctx: ActionContext,
    *,
    reader: Any = None,
    target: Any = None,
    metadata_hex: Any = None,
    confirm: Any = None,
) -> dict[str, Any]:
    _require_confirm(confirm)
    identifier = str(target or "").strip()
    if len(identifier) == 0:
        raise ValueError("target is required (ICCID, AID, or alias).")
    payload_hex = str(metadata_hex or "").strip().upper().replace(" ", "")
    if len(payload_hex) == 0:
        raise ValueError("metadata_hex is required.")
    try:
        bytes.fromhex(payload_hex)
    except ValueError as error:
        raise ValueError("metadata_hex must be valid hex.") from error

    reader_name = str(reader or "")
    reader_index = _resolve_reader_index(reader_name)
    argument = f"{identifier} {payload_hex}"
    result = _run_guarded_console_handler(
        reader_index, "_cmd_store_metadata", argument,
        reader_name=reader_name,
    )
    result.update({
        "reader_index": reader_index,
        "reader_name": _reader_label(reader_name),
        "target": identifier,
        "metadata_hex": payload_hex,
    })
    return result


# ----------------------------------------------------------------------
# Tranche 4 -- streaming flows (async-generator dispatchers)
# ----------------------------------------------------------------------


async def _dispatch_stream_discover(
    ctx: ActionContext,
    *,
    reader: Any = None,
) -> AsyncIterator[dict[str, Any]]:
    reader_name = str(reader or "")
    reader_index = _resolve_reader_index(reader_name)
    async for event in _stream_console(
        reader_index,
        "_cmd_eim_discover",
        argument="",
        connect_first=False,
        command_name="DISCOVER",
        start_message=f"DISCOVER: reader={_reader_label(reader_name)}",
        done_message="DISCOVER complete.",
        cancel_event=_cancel_event_from(ctx),
        reader_name=reader_name,
    ):
        yield event


async def _dispatch_stream_eim_authenticate(
    ctx: ActionContext,
    *,
    reader: Any = None,
    matching_id: Any = None,
) -> AsyncIterator[dict[str, Any]]:
    reader_name = str(reader or "")
    reader_index = _resolve_reader_index(reader_name)
    identifier = str(matching_id or "").strip()
    async for event in _stream_console(
        reader_index,
        "_cmd_eim_authenticate",
        argument=identifier,
        connect_first=False,
        command_name="EIM-AUTHENTICATE",
        start_message=(
            f"EIM-AUTHENTICATE: reader={_reader_label(reader_name)}"
            + (f" matchingId={identifier}" if identifier else "")
        ),
        done_message="EIM-AUTHENTICATE complete.",
        cancel_event=_cancel_event_from(ctx),
        reader_name=reader_name,
    ):
        yield event


async def _dispatch_stream_eim_download(
    ctx: ActionContext,
    *,
    reader: Any = None,
    entries: Any = None,
) -> AsyncIterator[dict[str, Any]]:
    reader_name = str(reader or "")
    reader_index = _resolve_reader_index(reader_name)
    # The form takes bare 1-based entry numbers; the console selector spells
    # them "--1,2", so accept either shape and normalise here.
    selection = str(entries or "").replace(" ", "").strip("-")
    argument = ""
    if len(selection) > 0:
        argument = "--" + selection
    async for event in _stream_console(
        reader_index,
        "_cmd_eim_download",
        argument=argument,
        connect_first=False,
        command_name="DOWNLOAD",
        start_message=(
            f"EIM-DOWNLOAD: reader={_reader_label(reader_name)}"
            + (f" entries={selection}" if selection else "")
        ),
        done_message="EIM-DOWNLOAD complete.",
        cancel_event=_cancel_event_from(ctx),
        reader_name=reader_name,
    ):
        yield event


async def _dispatch_stream_device_function(
    ctx: ActionContext,
    *,
    reader: Any = None,
    function: Any = None,
    refresh: Any = None,
    report: Any = None,
    confirm: Any = None,
) -> AsyncIterator[dict[str, Any]]:
    if not bool(confirm):
        yield {"level": "error", "message": _CONFIRM_ERROR}
        yield {"level": "done", "message": "DEVICE-FUNCTION refused (unconfirmed).", "ok": False}
        return
    name = str(function or "").strip().lower()
    if name not in ("rollback", "fallback", "return"):
        yield {"level": "error", "message": "function must be rollback, fallback or return."}
        yield {"level": "done", "message": "DEVICE-FUNCTION refused.", "ok": False}
        return
    argument = (
        f"{name} refresh={'yes' if bool(refresh) else 'no'} "
        f"report={'no' if report is False else 'yes'}"
    )
    reader_name = str(reader or "")
    async for event in _stream_console(
        _resolve_reader_index(reader_name),
        "_cmd_device_function",
        argument=argument,
        connect_first=False,
        command_name="DEVICE-FUNCTION",
        start_message=f"DEVICE-FUNCTION {argument}: reader={_reader_label(reader_name)}",
        done_message="DEVICE-FUNCTION complete.",
        cancel_event=_cancel_event_from(ctx),
        reader_name=reader_name,
    ):
        yield event


async def _dispatch_stream_download_profile_live(
    ctx: ActionContext,
    *,
    reader: Any = None,
    activation_code: Any = None,
    confirm: Any = None,
) -> AsyncIterator[dict[str, Any]]:
    if not bool(confirm):
        yield {"level": "error", "message": _CONFIRM_ERROR}
        yield {"level": "done", "message": "DOWNLOAD-AC refused (unconfirmed).", "ok": False}
        return
    code = str(activation_code or "").strip()
    if len(code) == 0:
        yield {"level": "error", "message": "activation_code is required."}
        yield {"level": "done", "message": "DOWNLOAD-AC aborted.", "ok": False}
        return
    reader_name = str(reader or "")
    reader_index = _resolve_reader_index(reader_name)
    async for event in _stream_console(
        reader_index,
        "_download_activation_code",
        argument=code,
        connect_first=False,
        command_name="DOWNLOAD-PROFILE",
        start_message=f"DOWNLOAD-AC: reader={_reader_label(reader_name)}",
        done_message="DOWNLOAD-AC complete.",
        cancel_event=_cancel_event_from(ctx),
        reader_name=reader_name,
    ):
        yield event


async def _dispatch_stream_flow(
    ctx: ActionContext,
    *,
    reader: Any = None,
    matching_id: Any = None,
    confirm: Any = None,
) -> AsyncIterator[dict[str, Any]]:
    if not bool(confirm):
        yield {"level": "error", "message": _CONFIRM_ERROR}
        yield {"level": "done", "message": "FLOW refused (unconfirmed).", "ok": False}
        return
    reader_name = str(reader or "")
    reader_index = _resolve_reader_index(reader_name)
    identifier = str(matching_id or "").strip()
    async for event in _stream_console(
        reader_index,
        "_cmd_flow",
        argument=identifier,
        connect_first=False,
        command_name="FLOW",
        start_message=(
            f"FLOW: reader={_reader_label(reader_name)}"
            + (f" matchingId={identifier}" if identifier else "")
        ),
        done_message="FLOW complete.",
        cancel_event=_cancel_event_from(ctx),
        reader_name=reader_name,
    ):
        yield event


async def _dispatch_stream_verify_scp11(
    ctx: ActionContext,
    *,
    reader: Any = None,
    matching_id: Any = None,
) -> AsyncIterator[dict[str, Any]]:
    reader_name = str(reader or "")
    reader_index = _resolve_reader_index(reader_name)
    identifier = str(matching_id or "").strip()
    async for event in _stream_console(
        reader_index,
        "_cmd_verify_scp11",
        argument=identifier,
        connect_first=False,
        command_name="VERIFY-SCP11",
        start_message=(
            f"VERIFY-SCP11: reader={_reader_label(reader_name)}"
            + (f" matchingId={identifier}" if identifier else "")
        ),
        done_message="VERIFY-SCP11 complete.",
        cancel_event=_cancel_event_from(ctx),
        reader_name=reader_name,
    ):
        yield event


async def _dispatch_stream_add_initial_eim(
    ctx: ActionContext,
    *,
    reader: Any = None,
    confirm: Any = None,
    **values: Any,
) -> AsyncIterator[dict[str, Any]]:
    """Build AddInitialEim from the form, then send eUICCMemoryReset and the request.

    The build runs before any card contact, so a bad input ends the stream
    with nothing sent; the console's ``_send_add_initial_eim_hex`` (the
    routine the eSIM Live ADD-INITIAL-EIM wizard ends in) does the sending.
    """
    if not bool(confirm):
        yield {"level": "error", "message": _CONFIRM_ERROR}
        yield {"level": "done", "message": "ADD-INITIAL-EIM refused (unconfirmed).", "ok": False}
        return
    from SCP11.shared.eim_builder import EimBuilderError, build_add_initial_eim

    reader_name = str(reader or "")
    yield {"level": "info", "message": f"ADD-INITIAL-EIM: reader={_reader_label(reader_name)}"}
    try:
        result = build_add_initial_eim(builder_inputs_from_form(values))
    except EimBuilderError as error:
        yield {"level": "error", "message": f"AddInitialEim not built: {error}"}
        yield {"level": "done", "message": "ADD-INITIAL-EIM aborted; nothing was sent.", "ok": False}
        return
    saved_line = save_form_configuration(values, result.inputs)
    if saved_line:
        yield {"level": "info", "message": saved_line}
    for indent, label, value in result.summary_rows():
        yield {"level": "info", "message": f"{'  ' * indent}{label}: {value}"}
    for finding in result.findings:
        level = "warn" if finding.severity == "warning" else "info"
        yield {"level": level, "message": f"{finding.severity}: {finding.text}"}
    reader_index = _resolve_reader_index(reader_name)
    async for event in _stream_console(
        reader_index,
        "_send_add_initial_eim_hex",
        argument=result.request.hex().upper(),
        connect_first=True,
        done_message="ADD-INITIAL-EIM complete.",
        cancel_event=_cancel_event_from(ctx),
        reader_name=reader_name,
        succeeded=lambda console: bool(getattr(console, "_add_initial_eim_succeeded", False)),
    ):
        yield event


# ----------------------------------------------------------------------
# Spec registration
# ----------------------------------------------------------------------


GET_EID_SPEC = ActionSpec(
    id="scp11_live.get_eid",
    subsystem="eSIM Management",
    title="Get EID",
    description=(
        "Open a short-lived PC/SC channel, read the EID with ES10 GetEID "
        "on the ISD-R (GET DATA 5A on the ECASD for a card without it), "
        "and close the channel again."
    ),
    inputs=(
        ActionField(
            name="reader",
            label="Reader",
            kind="reader",
            required=False,
            default="",
            help="PC/SC reader name (leave empty for the first reader).",
        ),
    ),
    output_kind="json",
    dispatcher=_dispatch_get_eid,
    requires_card=True,
    streams=False,
    tags=("scp11", "read-only", "eid"),
)


LIST_PROFILES_SPEC = ActionSpec(
    id="scp11_live.list_profiles",
    subsystem="eSIM Management",
    title="List profiles (ES10c)",
    description=(
        "Fetch ProfilesInfo via ES10c GetProfilesInfo (BF2D00, SGP.22 v3.1 "
        "§5.7.15) and return a decoded row per E3 entry: ICCID, state, "
        "class, nickname, AID."
    ),
    inputs=(
        ActionField(
            name="reader",
            label="Reader",
            kind="reader",
            required=False,
            default="",
            help="PC/SC reader name (leave empty for the first reader).",
        ),
    ),
    output_kind="table",
    dispatcher=_dispatch_list_profiles,
    requires_card=True,
    streams=False,
    tags=("scp11", "read-only", "profiles"),
)


GET_SMDP_SPEC = ActionSpec(
    id="scp11_live.get_smdp",
    subsystem="eSIM Management",
    title="Get SM-DP+ / SM-DS",
    description=(
        "Fetch EuiccConfiguredData (BF3C00) and surface the default "
        "SM-DP+ address plus the root SM-DS as key/value rows."
    ),
    inputs=(
        ActionField(
            name="reader",
            label="Reader",
            kind="reader",
            required=False,
            default="",
            help="PC/SC reader name (leave empty for the first reader).",
        ),
    ),
    output_kind="key_value_lines",
    dispatcher=_dispatch_get_smdp,
    requires_card=True,
    streams=False,
    tags=("scp11", "read-only", "configured-data"),
)


LIST_NOTIFICATIONS_SPEC = ActionSpec(
    id="scp11_live.list_notifications",
    subsystem="eSIM Management",
    title="List pending notifications",
    description=(
        "Fetch the ES10b notification queue (BF2800) and decode each "
        "entry into (seq, event, address, ICCID). Shows which "
        "install/enable/disable/delete events the card has queued for "
        "delivery to the SM-DS."
    ),
    inputs=(
        ActionField(
            name="reader",
            label="Reader",
            kind="reader",
            required=False,
            default="",
            help="PC/SC reader name (leave empty for the first reader).",
        ),
    ),
    output_kind="table",
    dispatcher=_dispatch_list_notifications,
    requires_card=True,
    streams=False,
    tags=("scp11", "read-only", "notifications"),
)


EUICC_INFO2_SPEC = ActionSpec(
    id="scp11_live.euicc_info2",
    subsystem="eSIM Management",
    title="EUICCInfo2 (live)",
    description=(
        "Fetch EUICCInfo2 (BF2200) from the card and render the shared "
        "detail-lines view (SVN, firmware, capabilities, UICC CSN, CI "
        "pkids). Complements the offline 'EUICCInfo2 decode' tool "
        "action which accepts a pasted hex payload."
    ),
    inputs=(
        ActionField(
            name="reader",
            label="Reader",
            kind="reader",
            required=False,
            default="",
            help="PC/SC reader name (leave empty for the first reader).",
        ),
    ),
    output_kind="key_value_lines",
    dispatcher=_dispatch_get_euicc_info2,
    requires_card=True,
    streams=False,
    tags=("scp11", "read-only", "euicc-info2"),
)


get_registry().register(GET_EID_SPEC)
get_registry().register(LIST_PROFILES_SPEC)
get_registry().register(GET_SMDP_SPEC)
get_registry().register(LIST_NOTIFICATIONS_SPEC)
get_registry().register(EUICC_INFO2_SPEC)


# --- Tranche 1: read-only expansion ----------------------------------


EUICC_INFO1_SPEC = ActionSpec(
    id="scp11_live.euicc_info1",
    subsystem="eSIM Management",
    title="EUICCInfo1 (live)",
    description=(
        "Fetch EUICCInfo1 (BF2000) from the card -- decoded SVN, "
        "CI PK verification entries, and CI PK signing entries."
    ),
    inputs=(_reader_input_field(),),
    output_kind="key_value_lines",
    dispatcher=_dispatch_get_euicc_info1,
    requires_card=True,
    streams=False,
    tags=("scp11", "read-only", "euicc-info1"),
)


GET_RAT_SPEC = ActionSpec(
    id="scp11_live.get_rat",
    subsystem="eSIM Management",
    title="Rules Authorisation Table",
    description=(
        "Fetch the RulesAuthorisationTable (BF4300) -- decoded PPR IDs, "
        "PPR flags, and allowed operator entries."
    ),
    inputs=(_reader_input_field(),),
    output_kind="key_value_lines",
    dispatcher=_dispatch_get_rat,
    requires_card=True,
    streams=False,
    tags=("scp11", "read-only", "rat"),
)


GET_CERTS_SPEC = ActionSpec(
    id="scp11_live.get_certs",
    subsystem="eSIM Management",
    title="GetCerts",
    description=(
        "Fetch the GetCerts (BF5600) map -- decoded EUM and eUICC "
        "certificate presence and byte counts."
    ),
    inputs=(_reader_input_field(),),
    output_kind="key_value_lines",
    dispatcher=_dispatch_get_certs,
    requires_card=True,
    streams=False,
    tags=("scp11", "read-only", "certs"),
)


GET_EIM_CONFIG_SPEC = ActionSpec(
    id="scp11_live.get_eim_config",
    subsystem="eSIM Management",
    title="GetEimConfigurationData",
    description=(
        "Fetch GetEimConfigurationData (BF5500) -- decoded eIM entries "
        "with FQDN, OID, type, counter, and protocol fields."
    ),
    inputs=(_reader_input_field(),),
    output_kind="key_value_lines",
    dispatcher=_dispatch_get_eim_config,
    requires_card=True,
    streams=False,
    tags=("scp11", "read-only", "eim-config"),
)


AIDS_SPEC = ActionSpec(
    id="scp11_live.aids",
    subsystem="eSIM Management",
    title="AID alias registry",
    description=(
        "Return the local AID alias table used by ENABLE/DISABLE/DELETE "
        "target resolution. Reads the on-disk aid.txt -- no card needed."
    ),
    inputs=(),
    output_kind="table",
    dispatcher=_dispatch_aids,
    requires_card=False,
    streams=False,
    tags=("scp11", "read-only", "aid"),
)


STATUS_SPEC = ActionSpec(
    id="scp11_live.status",
    subsystem="eSIM Management",
    title="Live status",
    description=(
        "Compact 'reader + EID + configured SM-DP+/SM-DS' snapshot, "
        "equivalent to the shell STATUS output."
    ),
    inputs=(_reader_input_field(),),
    output_kind="key_value_lines",
    dispatcher=_dispatch_status,
    requires_card=True,
    streams=False,
    tags=("scp11", "read-only", "status"),
)


SCAN_SPEC = ActionSpec(
    id="scp11_live.scan",
    subsystem="eSIM Management",
    title="Scan (start snapshot)",
    description=(
        "Run the shell SCAN command: collect EID, issuer identity, "
        "profile list, configured data, notification count, and the "
        "EUICCInfo2 / eIM summaries used by the top-half pane."
    ),
    inputs=(_reader_input_field(),),
    output_kind="json",
    dispatcher=_dispatch_scan,
    requires_card=True,
    streams=False,
    tags=("scp11", "read-only", "scan"),
)


READ_METADATA_SPEC = ActionSpec(
    id="scp11_live.read_metadata",
    subsystem="eSIM Management",
    title="Get all profile metadata",
    description=(
        "Collect the ProfileMetadataView table for every profile: "
        "ICCID, AID, state, class, nickname, service provider, "
        "profile name, and PPR hex."
    ),
    inputs=(_reader_input_field(),),
    output_kind="table",
    dispatcher=_dispatch_read_metadata,
    requires_card=True,
    streams=False,
    tags=("scp11", "read-only", "metadata"),
)


GET_METADATA_SPEC = ActionSpec(
    id="scp11_live.get_metadata",
    subsystem="eSIM Management",
    title="Get profile metadata",
    description=(
        "Return metadata for every profile by default, or for a single "
        "profile when an ICCID, ISD-P AID, or alias is provided."
    ),
    inputs=(
        _reader_input_field(),
        ActionField(
            name="target",
            label="Target (optional ICCID / AID / alias)",
            kind="string",
            required=False,
            default="",
            placeholder="blank or ALL = every profile",
            help=(
                "Leave blank or enter ALL for every profile; enter an "
                "ISD-P AID, ICCID, or alias for one profile."
            ),
        ),
    ),
    output_kind="json",
    dispatcher=_dispatch_get_metadata,
    requires_card=True,
    streams=False,
    tags=("scp11", "read-only", "metadata"),
)


GET_POL_SPEC = ActionSpec(
    id="scp11_live.get_pol",
    subsystem="eSIM Management",
    title="Get Profile Policy Rules",
    description=(
        "Return the PPR hex and decoded rule names for a single "
        "profile -- mirrors the shell GET-POL output."
    ),
    inputs=(
        _reader_input_field(),
        ActionField(
            name="target",
            label="Target (ICCID / AID / alias)",
            kind="string",
            required=True,
            help="Any identifier accepted by the shell (ICCID, AID hex, or alias).",
        ),
    ),
    output_kind="key_value_lines",
    dispatcher=_dispatch_get_pol,
    requires_card=True,
    streams=False,
    tags=("scp11", "read-only", "policy"),
)


GET_ALL_DATA_SPEC = ActionSpec(
    id="scp11_live.get_all_data",
    subsystem="eSIM Management",
    title="Get all data (consolidated)",
    description=(
        "Run the consolidated discovery suite (EID + profiles + "
        "status + EuiccInfo1/2 + RAT + notifications + eIM config + "
        "certs) and surface the combined report."
    ),
    inputs=(_reader_input_field(),),
    output_kind="markdown",
    dispatcher=_dispatch_get_all_data,
    requires_card=True,
    streams=False,
    tags=("scp11", "read-only", "discovery"),
)


GET_ES9_SPEC = ActionSpec(
    id="scp11_live.get_es9",
    subsystem="eSIM Management",
    title="Show ES9 configuration",
    description=(
        "Return the live ES9 configuration view (base URL, TLS mode, "
        "CA bundle, default SM-DP+). No card access."
    ),
    inputs=(),
    output_kind="key_value_lines",
    dispatcher=_dispatch_get_es9,
    requires_card=False,
    streams=False,
    tags=("scp11", "read-only", "es9"),
)


ES9_CERT_INFO_SPEC = ActionSpec(
    id="scp11_live.es9_cert_info",
    subsystem="eSIM Management",
    title="Probe ES9 certificate",
    description=(
        "Probe the TLS chain exposed by the active ES9 endpoint. "
        "Useful when diagnosing CA-bundle / SNI issues before running "
        "FLOW / DOWNLOAD-AC."
    ),
    inputs=(),
    output_kind="markdown",
    dispatcher=_dispatch_es9_cert_info,
    requires_card=False,
    streams=False,
    tags=("scp11", "read-only", "es9", "tls"),
)


get_registry().register(EUICC_INFO1_SPEC)
get_registry().register(GET_RAT_SPEC)
get_registry().register(GET_CERTS_SPEC)
get_registry().register(GET_EIM_CONFIG_SPEC)
get_registry().register(AIDS_SPEC)
get_registry().register(STATUS_SPEC)
get_registry().register(SCAN_SPEC)
get_registry().register(READ_METADATA_SPEC)
get_registry().register(GET_METADATA_SPEC)
get_registry().register(GET_POL_SPEC)
get_registry().register(GET_ALL_DATA_SPEC)
get_registry().register(GET_ES9_SPEC)
get_registry().register(ES9_CERT_INFO_SPEC)


# --- Tranche 2: config writes (confirm-gated) ------------------------


SET_SMDP_SPEC = ActionSpec(
    id="scp11_live.set_smdp",
    subsystem="eSIM Management",
    title="Set default SM-DP+",
    description=(
        "Push a new default SM-DP+ address via the shell helper. "
        "Updates the inventory entry for the current EID. Gated by "
        "the confirm checkbox."
    ),
    inputs=(
        _reader_input_field(),
        ActionField(
            name="address",
            label="SM-DP+ address",
            kind="string",
            required=True,
            placeholder="smdp.example.com",
            help="FQDN only -- no scheme; the shell normalises the value.",
        ),
        _confirm_field(),
    ),
    output_kind="json",
    dispatcher=_dispatch_set_smdp,
    requires_card=True,
    streams=False,
    tags=("scp11", "config-write", "smdp"),
)


SET_ES9_SPEC = ActionSpec(
    id="scp11_live.set_es9",
    subsystem="eSIM Management",
    title="Set ES9 base URL",
    description=(
        "Switch the active ES9 base URL. Toggle 'persist' to also rewrite "
        "``SCP11/live/config.py::ES9_BASE_URL`` so the value survives "
        "restarts. Gated by the confirm checkbox."
    ),
    inputs=(
        ActionField(
            name="url",
            label="ES9 base URL",
            kind="string",
            required=True,
            placeholder="https://rsp.example.com/gsma/rsp2",
            help="Must start with http:// or https://. No trailing slash required.",
        ),
        ActionField(
            name="persist",
            label="Persist to config.py",
            kind="bool",
            required=False,
            default=False,
            help="Rewrite SCP11/live/config.py so the URL survives restarts.",
        ),
        _confirm_field(),
    ),
    output_kind="json",
    dispatcher=_dispatch_set_es9,
    requires_card=False,
    streams=False,
    tags=("scp11", "config-write", "es9"),
)


SET_ES9_TLS_SPEC = ActionSpec(
    id="scp11_live.set_es9_tls",
    subsystem="eSIM Management",
    title="Set ES9 TLS verification",
    description=(
        "Toggle ES9 TLS verification (ON/OFF) on the active provider. "
        "Persist writes the change back to the runtime config file."
    ),
    inputs=(
        ActionField(
            name="mode",
            label="Mode",
            kind="enum",
            required=True,
            choices=["on", "off"],
            default="on",
            help="'on' requires a trusted chain; 'off' skips verification (test only).",
        ),
        ActionField(
            name="persist",
            label="Persist to config.py",
            kind="bool",
            required=False,
            default=False,
        ),
        _confirm_field(),
    ),
    output_kind="json",
    dispatcher=_dispatch_set_es9_tls,
    requires_card=False,
    streams=False,
    tags=("scp11", "config-write", "es9", "tls"),
)


SET_ES9_CA_SPEC = ActionSpec(
    id="scp11_live.set_es9_ca",
    subsystem="eSIM Management",
    title="Set ES9 CA bundle",
    description=(
        "Point ES9 at a specific CA bundle (or clear back to system trust "
        "by passing ``NONE``). Persist rewrites the runtime config file."
    ),
    inputs=(
        ActionField(
            name="path",
            label="CA bundle path (or NONE)",
            kind="path",
            required=True,
            placeholder="/etc/ssl/certs/ca-bundle.pem",
            help="Double-click to browse. Enter NONE to clear the override.",
        ),
        ActionField(
            name="persist",
            label="Persist to config.py",
            kind="bool",
            required=False,
            default=False,
        ),
        _confirm_field(),
    ),
    output_kind="json",
    dispatcher=_dispatch_set_es9_ca,
    requires_card=False,
    streams=False,
    tags=("scp11", "config-write", "es9", "ca"),
)


get_registry().register(SET_SMDP_SPEC)
get_registry().register(SET_ES9_SPEC)
get_registry().register(SET_ES9_TLS_SPEC)
get_registry().register(SET_ES9_CA_SPEC)


# --- Tranche 3: card mutations (confirm-gated) -----------------------


ENABLE_PROFILE_SPEC = ActionSpec(
    id="scp11_live.enable_profile",
    subsystem="eSIM Management",
    title="Enable profile",
    description=(
        "Enable the selected profile (by ICCID / AID / alias). Triggers "
        "the auto-disable+enable+REFRESH sequence the shell uses. Gated "
        "by the confirm checkbox."
    ),
    inputs=(
        _reader_input_field(),
        ActionField(
            name="target",
            label="Target (ICCID / AID / alias)",
            kind="string",
            required=True,
            help="Any identifier accepted by the shell.",
        ),
        _confirm_field(),
    ),
    output_kind="json",
    dispatcher=_dispatch_enable_profile,
    requires_card=True,
    streams=False,
    tags=("scp11", "mutation", "profile"),
)


DISABLE_PROFILE_SPEC = ActionSpec(
    id="scp11_live.disable_profile",
    subsystem="eSIM Management",
    title="Disable profile",
    description=(
        "Disable the selected profile (by ICCID / AID / alias). Gated "
        "by the confirm checkbox."
    ),
    inputs=(
        _reader_input_field(),
        ActionField(
            name="target",
            label="Target (ICCID / AID / alias)",
            kind="string",
            required=True,
        ),
        _confirm_field(),
    ),
    output_kind="json",
    dispatcher=_dispatch_disable_profile,
    requires_card=True,
    streams=False,
    tags=("scp11", "mutation", "profile"),
)


DELETE_PROFILE_SPEC = ActionSpec(
    id="scp11_live.delete_profile",
    subsystem="eSIM Management",
    title="Delete profile",
    description=(
        "Delete the selected profile from the eUICC. Irreversible -- "
        "double-check the target before confirming."
    ),
    inputs=(
        _reader_input_field(),
        ActionField(
            name="target",
            label="Target (ICCID / AID / alias)",
            kind="string",
            required=True,
        ),
        _confirm_field(
            label="I understand deleting a profile is irreversible",
        ),
    ),
    output_kind="json",
    dispatcher=_dispatch_delete_profile,
    requires_card=True,
    streams=False,
    tags=("scp11", "mutation", "profile", "destructive"),
)


RESET_CARD_SPEC = ActionSpec(
    id="scp11_live.reset_card",
    subsystem="eSIM Management",
    title="Reset card session",
    description=(
        "Run the shell RESET command: hard-reset the card session "
        "(tear down logical channel, clear ephemeral state, "
        "re-run connect + load-credentials)."
    ),
    inputs=(
        _reader_input_field(),
        _confirm_field(),
    ),
    output_kind="json",
    dispatcher=_dispatch_reset_card,
    requires_card=True,
    streams=False,
    tags=("scp11", "mutation", "session"),
)


REMOVE_NOTIFICATION_SPEC = ActionSpec(
    id="scp11_live.remove_notification",
    subsystem="eSIM Management",
    title="Remove notification",
    description=(
        "Remove a single notification from the queue by sequence "
        "number. Gated by the confirm checkbox."
    ),
    inputs=(
        _reader_input_field(),
        ActionField(
            name="seq",
            label="Sequence number",
            kind="int",
            required=True,
            min_value=0,
        ),
        _confirm_field(),
    ),
    output_kind="json",
    dispatcher=_dispatch_remove_notification,
    requires_card=True,
    streams=False,
    tags=("scp11", "mutation", "notification"),
)


CLEAR_NOTIFICATIONS_SPEC = ActionSpec(
    id="scp11_live.clear_notifications",
    subsystem="eSIM Management",
    title="Clear all notifications",
    description=(
        "Iterate the notification list and remove every entry. Use "
        "after a flow that queued notifications you do not want to "
        "deliver to the SM-DS."
    ),
    inputs=(
        _reader_input_field(),
        _confirm_field(),
    ),
    output_kind="json",
    dispatcher=_dispatch_clear_notifications,
    requires_card=True,
    streams=False,
    tags=("scp11", "mutation", "notification"),
)


SET_POL_SPEC = ActionSpec(
    id="scp11_live.set_pol",
    subsystem="eSIM Management",
    title="Set Profile Policy Rules",
    description=(
        "Request a PPR update for a profile. Currently routed through "
        "the guarded-provisioning placeholder in the shell -- surfaces "
        "the request without issuing an APDU. Gated by the confirm "
        "checkbox."
    ),
    inputs=(
        _reader_input_field(),
        ActionField(
            name="target",
            label="Target (ICCID / AID / alias)",
            kind="string",
            required=True,
        ),
        ActionField(
            name="pol_hex",
            label="PPR payload (hex)",
            kind="hex",
            required=True,
            placeholder="e.g. 810101",
        ),
        _confirm_field(),
    ),
    output_kind="json",
    dispatcher=_dispatch_set_pol,
    requires_card=True,
    streams=False,
    tags=("scp11", "mutation", "policy"),
)


STORE_METADATA_SPEC = ActionSpec(
    id="scp11_live.store_metadata",
    subsystem="eSIM Management",
    title="Store profile metadata",
    description=(
        "Request a metadata update for a profile. Routed through the "
        "guarded-provisioning placeholder in the shell -- surfaces the "
        "request without issuing an APDU."
    ),
    inputs=(
        _reader_input_field(),
        ActionField(
            name="target",
            label="Target (ICCID / AID / alias)",
            kind="string",
            required=True,
        ),
        ActionField(
            name="metadata_hex",
            label="Metadata payload (hex)",
            kind="hex",
            required=True,
        ),
        _confirm_field(),
    ),
    output_kind="json",
    dispatcher=_dispatch_store_metadata,
    requires_card=True,
    streams=False,
    tags=("scp11", "mutation", "metadata"),
)


get_registry().register(ENABLE_PROFILE_SPEC)
get_registry().register(DISABLE_PROFILE_SPEC)
get_registry().register(DELETE_PROFILE_SPEC)
get_registry().register(RESET_CARD_SPEC)
get_registry().register(REMOVE_NOTIFICATION_SPEC)
get_registry().register(CLEAR_NOTIFICATIONS_SPEC)
get_registry().register(SET_POL_SPEC)
get_registry().register(STORE_METADATA_SPEC)


# --- Tranche 4: streaming flows --------------------------------------


DISCOVER_SPEC = ActionSpec(
    id="scp11_live.discover",
    subsystem="eSIM Management",
    title="Discover (SGP.32)",
    description=(
        "Run the SGP.32 / consolidated discovery suite. Streams the "
        "console output live so you can watch each retrieval complete."
    ),
    inputs=(_reader_input_field(),),
    output_kind="log_stream",
    dispatcher=_dispatch_stream_discover,
    requires_card=True,
    streams=True,
    tags=("scp11", "stream", "discover"),
)


EIM_AUTHENTICATE_SPEC = ActionSpec(
    id="scp11_live.eim_authenticate",
    subsystem="eSIM Management",
    title="eIM authenticate",
    description=(
        "Run the SCP11 authentication phase only (connect, load "
        "credentials, Get eUICC Challenge, AuthenticateServer). Does "
        "not download a profile."
    ),
    inputs=(
        _reader_input_field(),
        ActionField(
            name="matching_id",
            label="Matching ID (optional)",
            kind="string",
            required=False,
            default="",
        ),
    ),
    output_kind="log_stream",
    dispatcher=_dispatch_stream_eim_authenticate,
    requires_card=True,
    streams=True,
    tags=("scp11", "stream", "authenticate"),
)


# How long a stopped listener is given to answer the call in flight, close its port and release the card.
_EIM_LISTEN_SETTLE_SECONDS = 20.0


def _eim_listen_argument(port: Any, notifications: Any, calls: Any, idle: Any) -> str:
    """The EIM-LISTEN options a form may give: loopback and plain HTTP, never a host or a file."""
    choice = str(notifications or "deliver").strip().lower()
    if choice not in ("deliver", "keep"):
        raise ValueError("Notifications is deliver or keep.")
    parts = [f"port={int(port) if str(port if port is not None else '').strip() else 8746}", f"notifications={choice}"]
    if str(calls if calls is not None else "").strip() not in ("", "0"):
        parts.append(f"calls={int(calls)}")
    if str(idle if idle is not None else "").strip() not in ("", "0"):
        parts.append(f"idle={int(idle)}")
    return " ".join(parts)


async def _dispatch_stream_eim_listen(
    ctx: ActionContext,
    *,
    reader: Any = None,
    port: Any = None,
    notifications: Any = None,
    calls: Any = None,
    idle: Any = None,
) -> AsyncIterator[dict[str, Any]]:
    """EIM-LISTEN as a stream: the reader is held until Cancel, the call limit or the idle limit ends it.

    The console verb reads the run's stop flag, so Cancel, a closed page and a
    server that shuts down all end the listener and give the reader back.
    """
    reader_name = str(reader or "")
    reader_index = _resolve_reader_index(reader_name)
    argument = _eim_listen_argument(port, notifications, calls, idle)
    async for event in _stream_console(
        reader_index,
        "_cmd_eim_listen",
        argument=argument,
        connect_first=False,
        command_name="EIM-LISTEN",
        start_message=f"EIM-LISTEN: reader={_reader_label(reader_name)} {argument}",
        done_message="EIM-LISTEN ended.",
        cancel_event=_cancel_event_from(ctx),
        reader_name=reader_name,
        # A caller the listener refused or a package the card work failed on prints a line of its own; the
        # stream has failed only when the listener itself did not run to its end.
        succeeded=lambda console: bool(getattr(console, "_last_eim_listen_ok", False)),
        settle_seconds=_EIM_LISTEN_SETTLE_SECONDS,
    ):
        yield event


EIM_LISTEN_SPEC = ActionSpec(
    id="scp11_live.eim_listen",
    subsystem="eSIM Management",
    title="Listen for injected eIM packages",
    description=(
        "Hold the reader as an IPAd that takes eIM Packages an eIM injects with ESipa.TransferEimPackage "
        "(GSMA SGP.32 v1.3 section 3.1.1.2), on the loopback over plain HTTP, until Cancel. The Local eIM's "
        "Inject to IPA is the caller. With Notifications set to deliver, the card's pending Notifications go to "
        "their SM-DP+ after each package, the one an injected enable or disable creates included; keep leaves "
        "them on the eUICC. HTTPS for an eIM on another host is started from a terminal (EIM-LISTEN)."
    ),
    inputs=(
        _reader_input_field(),
        ActionField(
            name="port",
            label="Port",
            kind="int",
            required=False,
            default=8746,
            min_value=0,
            max_value=65535,
            help="Loopback port to listen on; 0 takes any free port. The stream prints the address to inject to.",
        ),
        ActionField(
            name="notifications",
            label="Notifications",
            kind="enum",
            required=False,
            choices=["deliver", "keep"],
            default="deliver",
            help="deliver: post pending Notifications to their SM-DP+ after each package. keep: leave them on "
                 "the eUICC.",
        ),
        ActionField(
            name="calls",
            label="Stop after calls",
            kind="int",
            required=False,
            min_value=0,
            help="End by itself after this many calls; empty or 0 listens until Cancel.",
        ),
        ActionField(
            name="idle",
            label="Stop after idle seconds",
            kind="int",
            required=False,
            min_value=0,
            help="End by itself after this many seconds without a call; empty or 0 listens until Cancel.",
        ),
    ),
    output_kind="log_stream",
    dispatcher=_dispatch_stream_eim_listen,
    requires_card=True,
    streams=True,
    tags=("scp11", "stream", "eim-listen", "destructive"),
)


EIM_DOWNLOAD_SPEC = ActionSpec(
    id="scp11_live.eim_download",
    subsystem="eSIM Management",
    title="eIM download (SGP.32)",
    description=(
        "Run the eIM poll+relay flow. May queue REFRESH and rewrite notifications."
    ),
    inputs=(
        _reader_input_field(),
        ActionField(
            name="entries",
            label="eIM entries",
            kind="string",
            required=False,
            default="",
            placeholder="1,2",
            help=(
                "Poll only these eIM configuration entries, counting from 1 "
                "in BF55 order. Blank polls every configured entry."
            ),
        ),
    ),
    output_kind="log_stream",
    dispatcher=_dispatch_stream_eim_download,
    requires_card=True,
    streams=True,
    tags=("scp11", "stream", "eim-download", "destructive"),
)


DEVICE_FUNCTION_SPEC = ActionSpec(
    id="scp11_live.device_function",
    subsystem="eSIM Management",
    title="Device rollback / fallback (SGP.32)",
    description=(
        "As the IoT Device's IPA: ES10b.ProfileRollback, ExecuteFallbackMechanism or "
        "ReturnFromFallback, a card reset, then the eIM is told (the rollback's eUICC "
        "Package Result, or notifyStateChange with stateChangeCause)."
    ),
    inputs=(
        _reader_input_field(),
        ActionField(
            name="function",
            label="Function",
            kind="enum",
            required=True,
            choices=["rollback", "fallback", "return"],
            default="rollback",
            help="rollback: ProfileRollback; fallback: ExecuteFallbackMechanism; return: ReturnFromFallback.",
        ),
        ActionField(
            name="refresh",
            label="refreshFlag",
            kind="bool",
            required=False,
            default=False,
            help="Off: the eUICC switches at once. The card is reset afterwards either way.",
        ),
        ActionField(
            name="report",
            label="Tell the eIM now",
            kind="bool",
            required=False,
            default=True,
            help="Run the eIM poll that reports the change right after the function.",
        ),
        _confirm_field(),
    ),
    output_kind="log_stream",
    dispatcher=_dispatch_stream_device_function,
    requires_card=True,
    streams=True,
    tags=("scp11", "stream", "device-function", "destructive"),
)


DOWNLOAD_PROFILE_LIVE_SPEC = ActionSpec(
    id="scp11_live.download_profile",
    subsystem="eSIM Management",
    title="Download profile (activation code)",
    description=(
        "Parse an LPA:1$... activation code, retarget the ES9 client, "
        "and run the full SGP.22 download flow via the shell helper. "
        "Modifies the card; gated by the confirm checkbox."
    ),
    inputs=(
        _reader_input_field(),
        ActionField(
            name="activation_code",
            label="Activation code",
            kind="string",
            required=True,
            placeholder="LPA:1$smdp.example.com$MATCHING-ID",
        ),
        _confirm_field(
            label="I understand this installs a new profile on the card",
        ),
    ),
    output_kind="log_stream",
    dispatcher=_dispatch_stream_download_profile_live,
    requires_card=True,
    streams=True,
    tags=("scp11", "stream", "download", "destructive"),
)


FLOW_SPEC = ActionSpec(
    id="scp11_live.flow",
    subsystem="eSIM Management",
    title="Full SCP11 flow",
    description=(
        "Run the full SGP.22 FLOW using the currently configured "
        "SM-DP+ / ES9 target. Gated by the confirm checkbox."
    ),
    inputs=(
        _reader_input_field(),
        ActionField(
            name="matching_id",
            label="Matching ID (optional)",
            kind="string",
            required=False,
            default="",
        ),
        _confirm_field(
            label="I understand this installs a new profile on the card",
        ),
    ),
    output_kind="log_stream",
    dispatcher=_dispatch_stream_flow,
    requires_card=True,
    streams=True,
    tags=("scp11", "stream", "flow", "destructive"),
)


ADD_INITIAL_EIM_SPEC = ActionSpec(
    id="scp11_live.add_initial_eim",
    subsystem="eSIM Management",
    title="AddInitialEim send",
    description=SEND_DESCRIPTION,
    inputs=SEND_FIELDS,
    output_kind="log_stream",
    dispatcher=_dispatch_stream_add_initial_eim,
    requires_card=True,
    streams=True,
    tags=("scp11", "stream", "sgp32", "eim", "destructive"),
)


VERIFY_SCP11_SPEC = ActionSpec(
    id="scp11_live.verify_scp11",
    subsystem="eSIM Management",
    title="Verify SCP11 handshake",
    description=(
        "Run the SCP11 authentication diagnostic: connect, load "
        "credentials, get challenge, AuthenticateServer, and capture "
        "transactionId / euiccSignature1. Non-destructive."
    ),
    inputs=(
        _reader_input_field(),
        ActionField(
            name="matching_id",
            label="Matching ID (optional)",
            kind="string",
            required=False,
            default="",
        ),
    ),
    output_kind="log_stream",
    dispatcher=_dispatch_stream_verify_scp11,
    requires_card=True,
    streams=True,
    tags=("scp11", "stream", "verify"),
)


get_registry().register(DISCOVER_SPEC)
get_registry().register(EIM_AUTHENTICATE_SPEC)
get_registry().register(EIM_DOWNLOAD_SPEC)
get_registry().register(DEVICE_FUNCTION_SPEC)
get_registry().register(EIM_LISTEN_SPEC)
get_registry().register(DOWNLOAD_PROFILE_LIVE_SPEC)
get_registry().register(FLOW_SPEC)
get_registry().register(VERIFY_SCP11_SPEC)
get_registry().register(ADD_INITIAL_EIM_SPEC)
