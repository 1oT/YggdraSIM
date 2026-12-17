# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""Command Center actions of the Local OTA platform (``SCP80.ota_local``).

Each action is one call into ``SCP80.ota_local.service.OtaPlatform`` on the
default store (``YGGDRASIM_LOCAL_OTA_STORE``), the same calls the shell
(``python -m SCP80.ota_local``) and the MCP shell gate reach. Key values are
secret fields and are never returned: a key set reads back as "(set)".
"""

from __future__ import annotations

import contextlib
import io
from typing import Any

from .registry import ActionContext, ActionField, ActionSpec, get_registry

SUBSYSTEM = "Local OTA"


def _platform() -> Any:
    from SCP80.ota_local.service import OtaPlatform
    from SCP80.ota_local.store import OtaStore

    return OtaPlatform(OtaStore.default())


def _text(raw: Any) -> str:
    return str(raw or "").strip()


def _int(raw: Any, default: int | None = None) -> int | None:
    text = _text(raw)
    return int(text, 0) if text else default


def _keyset_view(keyset: Any) -> dict[str, Any]:
    from SCP80.ota_local.shell import OtaLocalShell

    return OtaLocalShell._keyset_view(keyset)


def _card_view(platform: Any, card: Any) -> dict[str, Any]:
    from SCP80.ota_local.store import PENDING_STATES

    return {
        "id": card.id, "name": card.name, "eid": card.eid, "iccid": card.iccid, "route": card.route,
        "reader": card.reader,
        "pending": len(platform.store.operations(card.id, states=PENDING_STATES)),
        "keysets": [_keyset_view(keyset) for keyset in platform.store.keysets(card.id)],
    }


def _outcome(outcome: Any, platform: Any) -> dict[str, Any]:
    return {"ok": outcome.operation.state != "ERROR", "lines": outcome.lines,
            "operation": platform.describe(outcome.operation)}


# -- dispatchers -------------------------------------------------------------------------


def _dispatch_cards(ctx: ActionContext) -> dict[str, Any]:
    platform = _platform()
    return {"cards": [_card_view(platform, card) for card in platform.store.cards()]}


def _dispatch_card_add(ctx: ActionContext, *, name: Any = None, eid: Any = None, iccid: Any = None,
                       route: Any = None, reader: Any = None) -> dict[str, Any]:
    platform = _platform()
    card = platform.add_card(_text(name), eid=_text(eid), iccid=_text(iccid), route=_text(route) or "reader",
                             reader=_text(reader))
    return {"ok": True, "card": _card_view(platform, card)}


def _dispatch_card_remove(ctx: ActionContext, *, card: Any = None, confirm: Any = None) -> dict[str, Any]:
    if not confirm:
        raise ValueError("confirm: removing a card removes its key sets and operations.")
    platform = _platform()
    record = platform.store.card(_text(card))
    platform.store.remove_card(record.id)
    return {"ok": True, "removed": record.name}


def _dispatch_keyset_scp80(ctx: ActionContext, *, card: Any = None, name: Any = None, domain: Any = None,
                           tar: Any = None, kic: Any = None, kid: Any = None, kic_indicator: Any = None,
                           kid_indicator: Any = None, spi: Any = None) -> dict[str, Any]:
    values = {key: _text(value) for key, value in (("tar", tar), ("kic", kic), ("kid", kid),
                                                    ("kic_indicator", kic_indicator),
                                                    ("kid_indicator", kid_indicator), ("spi", spi)) if _text(value)}
    keyset = _platform().put_scp80_keyset(_text(card), _text(name), domain=_text(domain), **values)
    return {"ok": True, "keyset": _keyset_view(keyset)}


def _dispatch_keyset_scp81(ctx: ActionContext, *, card: Any = None, name: Any = None, domain: Any = None,
                           psk_identity: Any = None, psk: Any = None, kvn: Any = None, kid: Any = None,
                           aid: Any = None, tls: Any = None, retry_counter: Any = None,
                           retry_delay: Any = None, poll_interval: Any = None) -> dict[str, Any]:
    values: dict[str, Any] = {"psk_identity": _text(psk_identity), "psk": _text(psk)}
    if _text(kvn):
        values["kvn"] = int(_text(kvn), 16)
    if _text(kid):
        values["kid"] = int(_text(kid), 16)
    if _text(aid):
        values["aid"] = _text(aid)
    if _text(tls):
        values["tls"] = _text(tls)
    if _text(retry_counter):
        values["retry_counter"] = int(_text(retry_counter))
        values["retry_delay"] = _int(retry_delay, 0)
    if _text(poll_interval):
        values["poll_interval"] = int(_text(poll_interval))
    keyset = _platform().put_scp81_keyset(_text(card), _text(name), domain=_text(domain), **values)
    return {"ok": True, "keyset": _keyset_view(keyset)}


def _dispatch_queue(ctx: ActionContext, *, card: Any = None, keyset: Any = None, kind: Any = None,
                    format: Any = None, script: Any = None, target_aid: Any = None,
                    note: Any = None) -> dict[str, Any]:
    platform = _platform()
    operation = platform.queue(_text(card), _text(keyset), kind=_text(kind) or "rfm",
                               fmt=_text(format) or "expanded", script_text=str(script or ""),
                               target_aid=_text(target_aid), note=_text(note))
    return {"ok": True, "operation": platform.describe(operation),
            "warnings": operation.data.get("warnings", [])}


def _dispatch_trigger(ctx: ActionContext, *, card: Any = None, keyset: Any = None, tls_keyset: Any = None,
                      host: Any = None, port: Any = None, uri: Any = None, http_host: Any = None,
                      agent: Any = None) -> dict[str, Any]:
    from SCP80.ota_local.shell import _session_parameters

    platform = _platform()
    record = platform.store.card(_text(card))
    tls_keys = platform.store.keyset(record.id, _text(tls_keyset)) if _text(tls_keyset) else None
    values = {key: _text(value) for key, value in (("host", host), ("port", port), ("uri", uri),
                                                    ("http_host", http_host), ("agent", agent)) if _text(value)}
    operation = platform.queue_trigger(record.id, _text(keyset), parameters=_session_parameters(values, tls_keys))
    return {"ok": True, "operation": platform.describe(operation)}


def _dispatch_params(ctx: ActionContext, *, card: Any = None, keyset: Any = None, tls_keyset: Any = None,
                     host: Any = None, port: Any = None, uri: Any = None, http_host: Any = None,
                     agent: Any = None, retry_counter: Any = None, retry_delay: Any = None) -> dict[str, Any]:
    from SCP80.ota_local import scripts
    from SCP80.ota_local.shell import _session_parameters

    platform = _platform()
    record = platform.store.card(_text(card))
    tls_keys = platform.store.keyset(record.id, _text(tls_keyset))
    values = {key: _text(value) for key, value in (("host", host), ("port", port), ("uri", uri),
                                                    ("http_host", http_host), ("agent", agent)) if _text(value)}
    if _text(retry_counter):
        values["retry"] = f"{_text(retry_counter)},{_text(retry_delay) or '0'}"
    apdu = scripts.store_session_parameters_apdu(_session_parameters(values, tls_keys))
    operation = platform.queue(record.id, _text(keyset), kind=scripts.KIND_RAM, fmt=scripts.FORMAT_EXPANDED,
                               script_text=apdu.hex().upper(),
                               note="STORE DATA '85': Administration Session Parameters (clause 3.8)")
    return {"ok": True, "operation": platform.describe(operation), "store_data": apdu.hex().upper()}


def _dispatch_operations(ctx: ActionContext, *, card: Any = None, which: Any = None) -> dict[str, Any]:
    from SCP80.ota_local.store import FINAL_STATES, PENDING_STATES

    platform = _platform()
    states = {"pending": PENDING_STATES, "done": FINAL_STATES, "all": ()}.get(_text(which) or "pending")
    card_id = platform.store.card(_text(card)).id if _text(card) else None
    return {"operations": [platform.describe(op) for op in platform.store.operations(card_id, states=states)]}


def _dispatch_operation(ctx: ActionContext, *, operation: Any = None) -> dict[str, Any]:
    platform = _platform()
    return {"operation": platform.describe(platform.store.operation(_int(operation)))}


def _dispatch_preview(ctx: ActionContext, *, operation: Any = None) -> dict[str, Any]:
    plan = _platform().preview(_int(operation))
    plan.pop("config", None)
    return {"plan": plan}


def _dispatch_cancel(ctx: ActionContext, *, operation: Any = None) -> dict[str, Any]:
    platform = _platform()
    return {"ok": True, "operation": platform.describe(platform.cancel(_int(operation)))}


def _dispatch_send(ctx: ActionContext, *, operation: Any = None, reader: Any = None) -> dict[str, Any]:
    from SCP80.ota_local.store import ROUTE_BRIDGE
    from yggdrasim_common import reader_claims

    platform = _platform()
    # The route claims nothing for this action (uses_reader): an empty field
    # sends to the card record's reader, which is the one claimed here.
    driven = platform.send_reader(_int(operation), _text(reader))
    trace = io.StringIO()
    # A card on the bridge route drives no reader here (send_reader answers ""): the bridge holds its own.
    bridged = platform.store.card(platform.store.operation(_int(operation)).card_id).route == ROUTE_BRIDGE
    hold = (contextlib.nullcontext() if bridged
            else reader_claims.held(reader_claims.reader_key(driven), "Local OTA send"))
    with hold:
        with contextlib.redirect_stdout(trace):
            outcome = platform.send(_int(operation), reader=_text(reader), holder="Local OTA send in the GUI")
    return {**_outcome(outcome, platform), "trace": trace.getvalue()}


def _dispatch_export(ctx: ActionContext, *, operation: Any = None) -> dict[str, Any]:
    platform = _platform()
    return _outcome(platform.export(_int(operation)), platform)


def _dispatch_por_import(ctx: ActionContext, *, operation: Any = None, por: Any = None) -> dict[str, Any]:
    platform = _platform()
    return _outcome(platform.import_por(_int(operation), str(por or "")), platform)


def _dispatch_cntr(ctx: ActionContext, *, card: Any = None) -> dict[str, Any]:
    return {"counters": _platform().counter_entries(_text(card))}


def _dispatch_cntr_set(ctx: ActionContext, *, card: Any = None, keyset: Any = None,
                       counter: Any = None) -> dict[str, Any]:
    platform = _platform()
    row = platform.set_next_counter(_text(card), _text(keyset), _text(counter))
    return {"ok": True, "set": row, "counters": platform.counter_entries(_text(card))}


def _dispatch_server_start(ctx: ActionContext, *, host: Any = None, port: Any = None,
                           tls: Any = None) -> dict[str, Any]:
    from SCP80.ota_local import scp81

    return {"ok": True, "server": scp81.start_background(_text(host) or "127.0.0.1",
                                                         _int(port, scp81.DEFAULT_PORT), _text(tls) or "both")}


def _dispatch_server_stop(ctx: ActionContext) -> dict[str, Any]:
    from SCP80.ota_local import scp81

    return {"ok": True, "stopped": scp81.stop_background()}


def _dispatch_server_info(ctx: ActionContext) -> dict[str, Any]:
    from SCP80.ota_local import scp81

    return {"server": scp81.read_status(), "psk_tls": scp81.psk_supported()}


def _dispatch_sessions(ctx: ActionContext, *, card: Any = None) -> dict[str, Any]:
    platform = _platform()
    card_id = platform.store.card(_text(card)).id if _text(card) else None
    return {"sessions": [session.__dict__ for session in platform.store.sessions(card_id)],
            "polling": platform.scp81_polling(card_id)}


# -- fields ------------------------------------------------------------------------------------


def _card_field(required: bool = True) -> ActionField:
    return ActionField(name="card", label="Card", kind="string", required=required, placeholder="test-card",
                       help="The card's name or number in the platform's store.")


def _operation_field() -> ActionField:
    return ActionField(name="operation", label="Operation", kind="int", required=True, min_value=1)


def _claims_no_reader(_inputs: dict[str, Any]) -> bool:
    return False


def _spec(action: str, title: str, description: str, dispatcher: Any, inputs: tuple[ActionField, ...] = (),
          *, tags: tuple[str, ...] = (), requires_card: bool = False,
          uses_reader: Any = None) -> ActionSpec:
    return ActionSpec(id=f"ota_local.{action}", subsystem=SUBSYSTEM, title=title, description=description,
                      inputs=inputs, output_kind="json", dispatcher=dispatcher, requires_card=requires_card,
                      tags=("ota_local", "scp80") + tags, uses_reader=uses_reader)


SPECS = (
    _spec("cards", "Cards", "The cards of the platform with their key sets (keys read as '(set)') and the "
          "number of operations waiting.", _dispatch_cards),
    _spec("card_add", "Card -- add", "Add a card record: its EID and ICCID name its counters (TS 102 225 v19 "
          "clause 5.1.1); the route is a reader, the bridge (a card in a modem behind a live HIL bridge started "
          "with ENVELOPE injection), or export for another way to the card.", _dispatch_card_add,
          (ActionField(name="name", label="Name", kind="string", required=True),
           ActionField(name="eid", label="EID", kind="string", placeholder="89049032..."),
           ActionField(name="iccid", label="ICCID", kind="string", placeholder="8988..."),
           ActionField(name="route", label="Route", kind="enum", choices=["reader", "bridge", "export"], default="reader"),
           ActionField(name="reader", label="Reader", kind="reader", help="PC/SC reader name; empty for index 0.")),
          # The reader field is stored on the record; adding one touches no card.
          uses_reader=_claims_no_reader),
    _spec("card_remove", "Card -- remove", "Remove a card record with its key sets and operations. The counters "
          "stay in the OTA shell's counter file.", _dispatch_card_remove,
          (_card_field(), ActionField(name="confirm", label="Remove the card and its operations", kind="bool")),
          tags=("destructive",)),
    _spec("keyset_scp80", "Key set -- SCP80", "A key set of a security domain and TAR: KIc, KID, their "
          "indicators and the SPI (TS 102 225 v19 clause 5.1.1). The SPI asks for ciphering and a cryptographic "
          "checksum; the PoR may be asked without security.", _dispatch_keyset_scp80,
          (_card_field(), ActionField(name="name", label="Name", kind="string", required=True),
           ActionField(name="domain", label="Security domain", kind="string", placeholder="MNO-SD"),
           ActionField(name="tar", label="TAR", kind="hex", required=True, placeholder="B00120"),
           ActionField(name="kic", label="KIc", kind="hex", required=True, secret=True),
           ActionField(name="kid", label="KID", kind="hex", required=True, secret=True),
           ActionField(name="kic_indicator", label="KIc indicator", kind="hex", placeholder="12"),
           ActionField(name="kid_indicator", label="KID indicator", kind="hex", placeholder="12"),
           ActionField(name="spi", label="SPI", kind="hex", placeholder="1639"))),
    _spec("keyset_scp81", "Key set -- SCP81", "A PSK TLS key set (GP Amendment B v1.2 clause 3.1, key type "
          "'85'): the PSK Identity names the card to the Remote Administration Server.", _dispatch_keyset_scp81,
          (_card_field(), ActionField(name="name", label="Name", kind="string", required=True),
           ActionField(name="domain", label="Security domain", kind="string", placeholder="ISD"),
           ActionField(name="psk_identity", label="PSK Identity", kind="string", required=True),
           ActionField(name="psk", label="PSK", kind="hex", required=True, secret=True),
           ActionField(name="kvn", label="Key version", kind="hex", placeholder="40"),
           ActionField(name="kid", label="Key identifier", kind="hex", placeholder="01"),
           ActionField(name="aid", label="Security domain AID", kind="hex"),
           ActionField(name="tls", label="TLS", kind="enum", choices=["both", "1.2", "1.3"], default="both"),
           ActionField(name="retry_counter", label="Retries", kind="int", min_value=0),
           ActionField(name="retry_delay", label="Retry delay (s)", kind="int", min_value=0),
           ActionField(name="poll_interval", label="Expected session interval (s)", kind="int", min_value=0,
                       help="The domain's own timer (clause 3.7); SCP81 sessions lists it as overdue past this."))),
    _spec("queue", "Queue a script", "Queue an RFM or RAM script (TS 102 226 v19 clause 5): one C-APDU a line, "
          "@immediate, @error-action and @chain for the expanded format.", _dispatch_queue,
          (_card_field(), ActionField(name="keyset", label="Key set", kind="string", required=True),
           ActionField(name="kind", label="Kind", kind="enum", choices=["rfm", "ram"], default="rfm"),
           ActionField(name="format", label="Format", kind="enum",
                       choices=["compact", "expanded", "expanded-indefinite"], default="expanded"),
           ActionField(name="script", label="Script", kind="text", required=True),
           ActionField(name="target_aid", label="Targeted application (SCP81)", kind="hex"),
           ActionField(name="note", label="Note", kind="string"))),
    _spec("trigger", "Queue a session trigger", "Queue the Administration Session Triggering Message (GP "
          "Amendment B v1.2 clause 3.7) as an SCP80 operation to the domain's TAR.", _dispatch_trigger,
          (_card_field(), ActionField(name="keyset", label="SCP80 key set", kind="string", required=True),
           ActionField(name="tls_keyset", label="SCP81 key set", kind="string"),
           ActionField(name="host", label="RAS address", kind="string", placeholder="192.0.2.10"),
           ActionField(name="port", label="RAS port", kind="int", min_value=1, max_value=65535),
           ActionField(name="uri", label="Administration URI", kind="string"),
           ActionField(name="http_host", label="Host header", kind="string"),
           ActionField(name="agent", label="Agent ID", kind="string"))),
    _spec("params", "Queue session parameters", "Queue the STORE DATA of a domain's Administration Session "
          "Parameters (GP Amendment B v1.2 clause 3.8, Table 3-4) as a RAM operation of the SCP80 key set.",
          _dispatch_params,
          (_card_field(), ActionField(name="keyset", label="SCP80 key set", kind="string", required=True),
           ActionField(name="tls_keyset", label="SCP81 key set", kind="string", required=True),
           ActionField(name="host", label="RAS address", kind="string", placeholder="192.0.2.10"),
           ActionField(name="port", label="RAS port", kind="int", min_value=1, max_value=65535),
           ActionField(name="uri", label="Administration URI", kind="string"),
           ActionField(name="http_host", label="Host header", kind="string"),
           ActionField(name="agent", label="Agent ID", kind="string"),
           ActionField(name="retry_counter", label="Retries", kind="int", min_value=0),
           ActionField(name="retry_delay", label="Retry delay (s)", kind="int", min_value=0))),
    _spec("operations", "Operations", "The queue: pending, finished or all operations.", _dispatch_operations,
          (_card_field(False), ActionField(name="which", label="Which", kind="enum",
                                           choices=["pending", "done", "all"], default="pending"))),
    _spec("operation", "Operation", "One operation with its PoR, counter and history.", _dispatch_operation,
          (_operation_field(),)),
    _spec("preview", "Preview", "The Command Packet and ENVELOPEs an operation would be sent as, with the next "
          "counter; nothing is spent.", _dispatch_preview, (_operation_field(),)),
    _spec("cancel", "Cancel", "Cancel an operation that was not sent.", _dispatch_cancel, (_operation_field(),)),
    _spec("send", "Send", "Send an SCP80 operation to the card in the reader, or through the HIL bridge for a card "
          "on the bridge route, and read its PoR.", _dispatch_send,
          (_operation_field(), ActionField(name="reader", label="Reader", kind="reader",
                                           help="Empty for the card record's reader.")),
          tags=("send",), requires_card=True, uses_reader=_claims_no_reader),
    _spec("export", "Export", "Hand out the Command Packet and its ENVELOPEs for another route "
          "(an SMSC, for example); the counter is spent.", _dispatch_export, (_operation_field(),)),
    _spec("por_import", "PoR -- import", "Read a PoR that came back another way: the SEND SHORT MESSAGE, the "
          "ENVELOPE's response data or the SMS-SUBMIT TPDUs.", _dispatch_por_import,
          (_operation_field(), ActionField(name="por", label="PoR (hex)", kind="text", required=True))),
    _spec("cntr", "Counters (CNTR)", "The counters of the card per key set and TAR, from the OTA shell's counter "
          "file.", _dispatch_cntr, (_card_field(),)),
    _spec("cntr_set", "Counters -- set", "Set the next counter of a key set, as the shell's COUNTERS SET: the "
          "correction a PoR of '02' (CNTR low, TS 102 225 v19 Table 5) calls for, or an unsecured '06' with CNTR "
          "zero. Nothing moves until it is set, and a PoR that verifies confirms it.", _dispatch_cntr_set,
          (_card_field(), ActionField(name="keyset", label="Key set", kind="string", required=True),
           ActionField(name="counter", label="Next counter (CNTR)", kind="hex", required=True,
                       placeholder="0000000019", help="5 octets, 10 hexadecimal digits."))),
    _spec("server_start", "Server -- start", "Start the Remote Administration Server (GP Amendment B v1.2, "
          "PSK TLS) in the background.", _dispatch_server_start,
          (ActionField(name="host", label="Address", kind="string", default="127.0.0.1"),
           ActionField(name="port", label="Port", kind="int", default=8443, min_value=1, max_value=65535),
           ActionField(name="tls", label="TLS", kind="enum", choices=["both", "1.2", "1.3"], default="both"))),
    _spec("server_stop", "Server -- stop", "Stop the Remote Administration Server.", _dispatch_server_stop),
    _spec("server_info", "Server", "Whether the Remote Administration Server runs, where, and whether this "
          "Python's ssl has PSK.", _dispatch_server_info),
    _spec("sessions", "SCP81 sessions", "The administration sessions the server held, with their resumes and "
          "notes.", _dispatch_sessions, (_card_field(False),)),
)

for _spec_entry in SPECS:
    get_registry().register(_spec_entry)
