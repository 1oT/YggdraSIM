# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""The Local OTA platform: cards, key sets per domain and TAR, a queue of RFM and RAM scripts per card.

SCP80 (TS 102 225 v19, TS 31.115 v19, TS 102 226 v19): a queued script is
built into a Command Packet when it is sent, with the counter the shared
counter file holds for the card's EID and ICCID, the key set and the TAR
(``SCP80/counters.py``); the packet goes to the card over a route (the
reader the card sits in, PC/SC or the simulated card; the card in a modem
behind a live HIL bridge, through the bridge's ENVELOPE injection; or an
export for a route outside the platform, such as an SMSC, whose
Proof of Receipt is imported back). The counter moves on
once the packet is delivered and is confirmed only by a PoR whose checksum
holds. SCP81 (GP Amendment B v1.2): scripts queued for an SCP81 key set wait
for the card's Administration Session on the Remote Administration Server
(``SCP80/ota_local/scp81.py``); the triggering message of clause 3.7 is an
SCP80 operation of its own.

Operation states: CREATED -> SENT -> DONE / ERROR, or CANCELED.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Optional

from SCP80.counters import CounterStore, counter_mode, counter_resync_suggested, keyset_ref, unsecured_security_error
from SCP80.crypto import checksum_length, spi1_checksum
from SCP80.ota_local import por as por_module
from SCP80.ota_local import scripts
from SCP80.ota_local.store import (
    PROTOCOL_SCP80,
    PROTOCOL_SCP81,
    ROUTE_BRIDGE,
    ROUTE_EXPORT,
    ROUTE_READER,
    STATE_CANCELED,
    STATE_CREATED,
    STATE_DONE,
    STATE_ERROR,
    STATE_SENT,
    Card,
    KeySet,
    Operation,
    OtaStore,
    StoreError,
    utc_now,
)

COUNTER_FILE = "ota_counters.json"
# SW1 values that end a script well (TS 102 221 v18.4 clause 10.2.1: normal processing and the warnings, which do
# not halt a command session, TS 102 226 v19 clause 4 item 3).
_GOOD_SW1 = (0x90, 0x91, 0x92, 0x61, 0x62, 0x63, 0x9F)
# Sessions read back per card to find a key set's last one.
SESSION_SCAN = 500

SCP81_TLS_VERSIONS = ("1.2", "1.3", "both")
_SCP80_FIELDS = ("tar", "spi", "kic_indicator", "kid_indicator", "kic", "kid")


class PlatformError(RuntimeError):
    """A request the platform refuses: wrong state, missing identity, a key set that does not fit."""


def default_counter_path() -> Path:
    """The OTA shell's counter file, so the shell and the platform share every card's counters."""
    from yggdrasim_common.runtime_paths import ensure_workspace_dir

    return Path(ensure_workspace_dir("SCP80")) / COUNTER_FILE


def _hex_field(name: str, value: str, lengths: tuple[int, ...]) -> str:
    cleaned = "".join(str(value or "").split()).upper()
    try:
        raw = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise PlatformError(f"{name} is not hex.") from exc
    if len(raw) not in lengths:
        raise PlatformError(f"{name} takes {' or '.join(str(n) for n in lengths)} octets, not {len(raw)}.")
    return cleaned


class PacketConfig:
    """The settings ``OtaPacketBuilder`` and ``Transport`` read, for one operation.

    The counter comes from the counter file and moves there, so
    ``increment_counter`` (the shell's own bookkeeping) does nothing here.
    """

    def __init__(self, keyset: KeySet, counter: str, *, reader: str = "", payload: str = "") -> None:
        from SCP80.config import ConfigManager

        self.data: dict[str, str] = dict(ConfigManager.DEFAULTS)
        for key in _SCP80_FIELDS:
            self.data[key] = keyset.get(key)
        for key in ("pid", "dcs", "cla", "sender", "tp_ud_max", "concat_sms", "reader_concat"):
            if keyset.get(key):
                self.data[key] = keyset.get(key)
        self.data["cntr"] = counter
        self.data["payload"] = payload
        self.data["transport"] = "reader"
        self.data["reader_idx"] = "0"
        self.data["reader_name"] = reader

    def get(self, key: str) -> str:
        return str(self.data.get(key, ""))

    def get_int(self, key: str) -> int:
        try:
            return int(self.data.get(key, "0"), 10)
        except ValueError:
            return 0

    def increment_counter(self) -> None:
        return None

    def save(self) -> None:
        return None


@dataclass
class SendOutcome:
    operation: Operation
    lines: list[str]


class OtaPlatform:
    def __init__(self, store: OtaStore | None = None, counter_path: Path | None = None) -> None:
        self.store = store if store is not None else OtaStore.default()
        self._counter_path = counter_path

    @property
    def counters(self) -> CounterStore:
        path = self._counter_path if self._counter_path is not None else default_counter_path()
        return CounterStore(path)

    # -- cards and key sets ----------------------------------------------------

    def add_card(self, name: str, *, eid: str = "", iccid: str = "", route: str = ROUTE_READER,
                 reader: str = "") -> Card:
        return self.store.add_card(name, eid=eid.upper(), iccid=iccid.upper(), route=route, reader=reader)

    def set_card(self, ref: int | str, **fields: str) -> Card:
        card = self.store.card(ref)
        for key, value in fields.items():
            if key not in ("name", "eid", "iccid", "route", "reader"):
                raise PlatformError(f"a card has no field {key!r}; name, eid, iccid, route or reader.")
            setattr(card, key, value.upper() if key in ("eid", "iccid") else value)
        self.store.update_card(card)
        return self.store.card(card.id)

    def put_scp80_keyset(self, card_ref: int | str, name: str, *, domain: str, tar: str, kic: str, kid: str,
                         kic_indicator: str = "12", kid_indicator: str = "12", spi: str = "1639",
                         **extra: str) -> KeySet:
        """A key set of TS 102 225 v19: KIc and KID with their indicators (Annex A.2), the SPI and the TAR."""
        card = self.store.card(card_ref)
        data = {
            "tar": _hex_field("tar", tar, (3,)),
            "spi": _hex_field("spi", spi, (2,)),
            "kic_indicator": _hex_field("kic_indicator", kic_indicator, (1,)),
            "kid_indicator": _hex_field("kid_indicator", kid_indicator, (1,)),
            "kic": _hex_field("kic", kic, (8, 16, 24, 32)),
            "kid": _hex_field("kid", kid, (8, 16, 24, 32)),
        }
        # TS 102 225 v19 clause 5.1.1: the OTA shell's builder writes the Command Packet SPI1 asks for, ciphered or
        # not, with no checksum, a CRC the KID names (clause 5.1.3.2) or a CC; a DS is reserved. The PoR's checksum
        # (SPI2 b4-b3) is checked with the same KID, so it is held to the same rule.
        spi1, spi2 = bytes.fromhex(data["spi"])
        kid_indicator = bytes.fromhex(data["kid_indicator"])[0]
        for octet, kind in (("first", spi1_checksum(spi1)), ("second", por_module.spi2_checksum(spi2))):
            try:
                checksum_length(kind, kid_indicator)
            except ValueError as exc:
                raise PlatformError(f"SPI {data['spi']}, {octet} octet: {exc}") from exc
        for key in ("pid", "dcs", "cla", "sender", "tp_ud_max", "concat_sms", "reader_concat"):
            if extra.get(key):
                data[key] = str(extra[key])
        return self.store.put_keyset(card.id, name, PROTOCOL_SCP80, domain, data)

    def put_scp81_keyset(self, card_ref: int | str, name: str, *, domain: str, psk_identity: str, psk: str,
                         kvn: int = 0x40, kid: int = 0x01, aid: str = "", tls: str = "1.2",
                         retry_counter: int | None = None, retry_delay: int = 0,
                         poll_interval: int = 0) -> KeySet:
        """A key set of GP Amendment B v1.2: the PSK TLS key (type '85', clause 3.1) and the domain's PSK Identity.

        The PSK is used as loaded (clause 3.9): neither Amendment B nor TS 102
        225 v19 (clause 4.2 leaves HTTPS to Amendment B) derives it.
        ``poll_interval`` is the interval at which the platform expects the
        domain to open a session of its own (clause 3.7, "an internal event");
        no standard parameter carries it to the card.
        """
        card = self.store.card(card_ref)
        if tls not in SCP81_TLS_VERSIONS:
            raise PlatformError(f"tls is one of {', '.join(SCP81_TLS_VERSIONS)}.")
        if not psk_identity:
            raise PlatformError("an SCP81 key set needs its PSK Identity.")
        data: dict[str, Any] = {
            "psk_identity": psk_identity,
            "psk": _hex_field("psk", psk, tuple(range(1, 65))),
            "kvn": int(kvn),
            "kid": int(kid),
            "aid": _hex_field("aid", aid, tuple(range(5, 17))) if aid else "",
            "tls": tls,
            "retry_delay": int(retry_delay),
            "poll_interval": int(poll_interval),
        }
        if retry_counter is not None:
            data["retry_counter"] = int(retry_counter)
        for other in self.store.keysets():
            if other.protocol == PROTOCOL_SCP81 and other.get("psk_identity") == psk_identity and not (
                other.card_id == card.id and other.name == name
            ):
                raise PlatformError(f"PSK Identity {psk_identity!r} is already key set {other.name!r} of card "
                                    f"{other.card_id}: the server finds a card by it.")
        return self.store.put_keyset(card.id, name, PROTOCOL_SCP81, domain, data)

    def keyset_for_identity(self, identity: str) -> Optional[KeySet]:
        for keyset in self.store.keysets():
            if keyset.protocol == PROTOCOL_SCP81 and keyset.get("psk_identity") == identity:
                return keyset
        return None

    # -- the queue ---------------------------------------------------------------

    def queue(self, card_ref: int | str, keyset_ref_: int | str, *, kind: str, fmt: str, script_text: str,
              target_aid: str = "", note: str = "") -> Operation:
        """Queue a script: compact or expanded for SCP80, expanded for SCP81 (Amendment B clause 3.4.2)."""
        card = self.store.card(card_ref)
        keyset = self.store.keyset(card.id, keyset_ref_)
        if kind not in (scripts.KIND_RFM, scripts.KIND_RAM):
            raise PlatformError(f"kind is {scripts.KIND_RFM} or {scripts.KIND_RAM}.")
        if keyset.protocol == PROTOCOL_SCP81 and fmt == scripts.FORMAT_COMPACT:
            raise PlatformError("SCP81 carries the expanded format only (GP Amendment B v1.2 clause 3.4.2).")
        if target_aid and keyset.protocol != PROTOCOL_SCP81:
            raise PlatformError("a targeted application is an SCP81 header (X-Admin-Targeted-Application); "
                                "SCP80 addresses by the key set's TAR.")
        script = scripts.parse_script(script_text)
        secured = scripts.build_secured_data(script, fmt)
        data = {
            "script": script_text.strip(),
            "secured": secured.hex().upper(),
            "commands": len(script.items),
            "warnings": list(script.warnings),
            "note": note,
            "history": [[utc_now(), "queued"]],
        }
        if target_aid:
            data["target_aid"] = _hex_field("target_aid", target_aid, tuple(range(5, 17)))
        operation = Operation(id=0, card_id=card.id, keyset_id=keyset.id, protocol=keyset.protocol, kind=kind,
                              format=fmt, state=STATE_CREATED, position=0, data=data)
        return self.store.insert_operation(operation)

    def queue_trigger(self, card_ref: int | str, scp80_keyset: int | str, scp81_keyset: int | str | None = None,
                      *, parameters: scripts.SessionParameters | None = None, note: str = "") -> Operation:
        """Queue the Administration Session Triggering Message (Amendment B clause 3.7) as an SCP80 operation.

        With *scp81_keyset* and no *parameters*, the trigger names that key
        set's PSK Identity and key (clause 3.8.2); every parameter left out is
        the domain's, then the ISD's (clause 3.7's completion rules).
        """
        card = self.store.card(card_ref)
        carrier = self.store.keyset(card.id, scp80_keyset)
        if carrier.protocol != PROTOCOL_SCP80:
            raise PlatformError("the triggering message travels as an SCP80 Command Packet (SGP.02 v4.3 "
                                "clause 2.4.3.1): name an SCP80 key set.")
        if parameters is None and scp81_keyset is not None:
            tls_keys = self.store.keyset(card.id, scp81_keyset)
            parameters = scripts.SessionParameters(
                psk_identity=tls_keys.get("psk_identity"), kvn=int(tls_keys.data.get("kvn", 0x40)),
                kid=int(tls_keys.data.get("kid", 1)),
            )
        secured = scripts.trigger_message(parameters)
        data = {
            "script": f"# Administration Session Triggering Message\n{secured.hex().upper()}",
            "secured": secured.hex().upper(),
            "commands": 0,
            "warnings": [],
            "note": note,
            "history": [[utc_now(), "queued"]],
        }
        operation = Operation(id=0, card_id=card.id, keyset_id=carrier.id, protocol=PROTOCOL_SCP80,
                              kind=scripts.KIND_TRIGGER, format=scripts.KIND_TRIGGER, state=STATE_CREATED,
                              position=0, data=data)
        return self.store.insert_operation(operation)

    def cancel(self, operation_id: int) -> Operation:
        operation = self.store.operation(operation_id)
        if operation.final:
            raise PlatformError(f"operation {operation.id} is {operation.state} already.")
        operation.state = STATE_CANCELED
        operation.data.setdefault("history", []).append([utc_now(), "canceled"])
        self.store.save_operation(operation)
        return operation

    def next_scp80(self, card_ref: int | str) -> Optional[Operation]:
        card = self.store.card(card_ref)
        waiting = self.store.operations(card.id, states=(STATE_CREATED,), protocol=PROTOCOL_SCP80)
        return waiting[0] if waiting else None

    # -- SCP80: build, send, export, PoR -------------------------------------------

    def _identity(self, card: Card) -> tuple[str, str]:
        if not card.eid or not card.iccid:
            raise PlatformError(
                f"card {card.name!r} has no EID and ICCID to key its counters by: the counters are kept per EID, ICCID, "
                "key set and TAR (SCP80/counters.py), so a card without both could reuse another card's counter. "
                "Read them from the card in the reader, or CARD SET it eid=<EID> iccid=<ICCID>."
            )
        return card.eid, card.iccid

    def counter_key(self, card: Card, keyset: KeySet) -> tuple[str, str, str, str]:
        eid, iccid = self._identity(card)
        return eid, iccid, keyset_ref(keyset.get("kic_indicator"), keyset.get("kid_indicator")), keyset.get("tar")

    def preview(self, operation_id: int) -> dict[str, Any]:
        """The packet the operation would be sent as, with the next counter; nothing is stored."""
        operation = self.store.operation(operation_id)
        card = self.store.card(operation.card_id)
        keyset = self.store.keyset_by_id(operation.keyset_id)
        if operation.protocol != PROTOCOL_SCP80:
            return {"secured": operation.data.get("secured"), "protocol": operation.protocol}
        eid, iccid, ks, tar = self.counter_key(card, keyset)
        counters = self.counters
        entry = counters.entry(eid, iccid, ks, tar)
        counter = entry["cntr"] if entry else "0000000001"
        return self._plan(keyset, counter, operation, card.reader)

    def _plan(self, keyset: KeySet, counter: str, operation: Operation, reader: str) -> dict[str, Any]:
        from SCP80.builder import OtaPacketBuilder

        config = PacketConfig(keyset, counter, reader=reader, payload=operation.data["secured"])
        plan = OtaPacketBuilder(config).build_plan(override_payload=operation.data["secured"])
        return {
            "counter": counter,
            "envelopes": list(plan.reader_apdus),
            "segments": len(plan.apdus),
            "command_packet": plan.block_0348.hex().upper(),
            "config": config,
        }

    def _take_counter(self, card: Card, keyset: KeySet) -> str:
        eid, iccid, ks, tar = self.counter_key(card, keyset)
        counters = self.counters
        counters.check_pair(eid, iccid)
        return counters.next_counter(eid, iccid, ks, tar, counter_mode(keyset.get("spi")))

    def _advance(self, card: Card, keyset: KeySet, sent: str) -> None:
        """A delivered packet spends its counter: the next is at least one above it."""
        eid, iccid, ks, tar = self.counter_key(card, keyset)
        counters = self.counters
        entry = counters.entry(eid, iccid, ks, tar)
        following = (int(sent, 16) + 1) & 0xFFFFFFFFFF
        if entry is None or int(entry["cntr"], 16) < following:
            counters.set_counter(eid, iccid, ks, tar, f"{following:010X}")

    @staticmethod
    def _hold_reader(reader: str, holder: str) -> Any:
        """Hold a local PC/SC reader against other processes; a simulated or remote one takes no lock."""
        from yggdrasim_common import reader_locks
        from yggdrasim_common.reader_claims import is_local_reader, reader_key

        key = reader_key(reader)
        if len(key) == 0 or not is_local_reader(key):
            return None
        return reader_locks.acquire(key, holder)

    def send_reader(self, operation_id: int, reader: str = "") -> str:
        """The reader a send of *operation_id* drives: *reader*, else the card record's ("" is index 0).

        A card on the bridge route drives no reader of this machine: the
        bridge holds its own, so "" is answered and nothing is claimed.
        """
        operation = self.store.operation(operation_id)
        card = self.store.card(operation.card_id)
        if card.route == ROUTE_BRIDGE:
            return ""
        return str(reader or "").strip() or card.reader

    def send(self, operation_id: int, *, connection: Any = None, reader: str = "",
             transport_factory: Callable[[Any], Any] | None = None,
             holder: str = "SEND in the Local OTA console",
             injector: Callable[[bytes], tuple[int, dict[str, Any]]] | None = None) -> SendOutcome:
        """Send an SCP80 operation to the card over its route; *connection* replaces the reader.

        *reader*, when given, is the reader for this send instead of the card record's.
        A local PC/SC reader is held across processes for the send
        (yggdrasim_common.reader_locks), in *holder*'s name.

        *connection* is any object with pyscard's ``transmit``: the tests pass
        a card OS host build that way, and a plugin route can.

        A card on the bridge route takes the ENVELOPEs through a live HIL
        bridge's ``POST /envelope`` (``_send_bridge``); *injector* replaces
        ``Tools.HilBridge.envelope_inject.inject_envelope`` there.
        """
        operation = self.store.operation(operation_id)
        if operation.protocol != PROTOCOL_SCP80:
            raise PlatformError(f"operation {operation.id} is SCP81: it waits for the card's session on the server.")
        if operation.state != STATE_CREATED:
            raise PlatformError(f"operation {operation.id} is {operation.state}; only a CREATED one is sent.")
        card = self.store.card(operation.card_id)
        keyset = self.store.keyset_by_id(operation.keyset_id)
        if connection is None and card.route == ROUTE_BRIDGE:
            return self._send_bridge(operation, card, keyset, injector)
        if connection is None and card.route != ROUTE_READER:
            raise PlatformError(f"card {card.name!r} takes the {card.route} route: EXPORT the operation instead.")
        from SCP80.transport import CardConnection, Transport

        lines: list[str] = []
        reader = str(reader or "").strip() or card.reader
        probe = PacketConfig(keyset, "0000000000", reader=reader)
        hold = self._hold_reader(reader, holder) if connection is None else None
        try:
            transport = transport_factory(probe) if transport_factory is not None else Transport(probe)
        except BaseException:
            if hold is not None:
                hold.release()
            raise
        try:
            if connection is not None:
                transport.conn = connection
                transport.active_protocol = CardConnection.T0_protocol
                transport._stk_bootstrap()
            elif not transport.connect():
                raise PlatformError(f"no card in reader {reader or 'index 0'!r}.")
            card = self._check_card(card, transport.card_identities(), lines)
            counter = self._take_counter(card, keyset)
            plan = self._plan(keyset, counter, operation, reader)
            transport.cfg = plan["config"]
            result = transport.send_ota_sequence(plan["envelopes"], payload_hex=operation.data["secured"])
        finally:
            try:
                if connection is None:
                    transport.disconnect()
            finally:
                if hold is not None:
                    hold.release()
        operation.data.update({
            "counter": counter,
            "route": "connection" if connection is not None else ROUTE_READER,
            "envelopes": plan["envelopes"],
            "sw": result.get("sw"),
            "segments": result.get("segment_count"),
        })
        if not result.get("delivered"):
            operation.state = STATE_ERROR
            operation.data["error"] = result.get("error") or "not delivered"
            operation.data.setdefault("history", []).append([utc_now(), f"not delivered: {operation.data['error']}"])
            self.store.save_operation(operation)
            lines.append(f"[-] operation {operation.id} not delivered: {operation.data['error']}")
            return SendOutcome(operation, lines)
        self._advance(card, keyset, counter)
        operation.state = STATE_SENT
        operation.data.setdefault("history", []).append([utc_now(), f"sent with counter {counter}"])
        lines.append(f"[+] operation {operation.id} sent: counter {counter}, {plan['segments']} short message(s).")
        decoded = result.get("por_decoded") or {}
        if result.get("pending_proactive"):
            operation.data["pending_proactive"] = result["pending_proactive"]
        if decoded.get("response_packet"):
            lines.extend(self._take_por(operation, card, keyset, bytes.fromhex(decoded["response_packet"])))
        elif not self._por_asked(keyset):
            operation.state = STATE_DONE
            operation.data["result"] = "delivered; the SPI asks for no PoR."
        else:
            operation.data["result"] = result.get("error") or "no PoR yet: import it with POR when it arrives."
            lines.append(f"[!] Warning: {operation.data['result']}")
        self.store.save_operation(operation)
        return SendOutcome(operation, lines)

    def _send_bridge(self, operation: Operation, card: Card, keyset: KeySet,
                     injector: Callable[[bytes], tuple[int, dict[str, Any]]] | None) -> SendOutcome:
        """Put the operation's ENVELOPEs on a card in a modem behind a live HIL bridge, in order.

        Each ENVELOPE (SMS-PP DOWNLOAD, 3GPP TS 31.111 v19.4 clause 7.1.1.2) goes
        through the bridge's ``POST /envelope``, which puts it on the card
        between two of the modem's commands and collects its answer. No
        identity is read: the counter is the card record's, as for EXPORT.

        - The bridge refuses the first ENVELOPE (off, no live session, the
          modem's command pending) or the card answers '93xx' to it (toolkit
          busy, nothing taken in): nothing reached the card, so the operation
          stays CREATED and its counter unspent, to be sent again.
        - A later segment refused, or a status that does not end a command
          well: not delivered (ERROR), the counter unspent, as on a reader.
        - Delivered: the counter is spent. A PoR in the last ENVELOPE's
          response data (SPI2 b6 '0', the UICC acknowledgement, TS 31.115 v19
          clause 4.2) is read at once. A '91xx' leaves the card's proactive
          command with it: the PoR by SEND SHORT MESSAGE goes to the modem
          when it next fetches, and is imported with POR.
        """
        if injector is None:
            from Tools.HilBridge.envelope_inject import inject_envelope as injector
        counter = self._take_counter(card, keyset)
        plan = self._plan(keyset, counter, operation, card.reader)
        lines: list[str] = []
        answers: list[dict[str, Any]] = []
        data = b""
        sw = ""
        for index, envelope in enumerate(plan["envelopes"], start=1):
            try:
                status, answer = injector(bytes.fromhex(envelope))
            except (OSError, RuntimeError) as error:
                status, answer = 0, {"error": f"{type(error).__name__}: {error}"}
            answer = dict(answer or {})
            answers.append({"segment": index, "http_status": status, **answer})
            refusal = ""
            if status != 200:
                refusal = f"the bridge refused ENVELOPE {index} ({status or 'no answer'}): " \
                          f"{answer.get('error') or answer}"
            else:
                sw = f"{answer.get('sw1', '')}{answer.get('sw2', '')}".upper()
                if sw[:2] == "93":
                    refusal = f"the card's toolkit is busy ('{sw}') at ENVELOPE {index}; nothing was taken in"
                elif sw[:2] not in ("90", "91", "61", "62", "63", "9E", "9F"):
                    refusal = f"the card answered '{sw or '?'}' to ENVELOPE {index}"
            if refusal and index == 1 and (status != 200 or sw[:2] == "93"):
                operation.data["bridge_answers"] = answers
                operation.data.setdefault("history", []).append([utc_now(), f"not sent: {refusal}"])
                self.store.save_operation(operation)
                lines.append(f"[-] operation {operation.id} not sent: {refusal}.")
                lines.append("[*] nothing reached the card: the operation stays CREATED and its counter unspent.")
                return SendOutcome(operation, lines)
            if refusal:
                operation.state = STATE_ERROR
                operation.data.update({"counter": counter, "route": ROUTE_BRIDGE, "envelopes": plan["envelopes"],
                                       "bridge_answers": answers, "sw": sw, "error": refusal})
                operation.data.setdefault("history", []).append([utc_now(), f"not delivered: {refusal}"])
                self.store.save_operation(operation)
                lines.append(f"[-] operation {operation.id} not delivered: {refusal}")
                return SendOutcome(operation, lines)
            try:
                data = bytes.fromhex(str(answer.get("data") or ""))
            except ValueError:
                data = b""
        self._advance(card, keyset, counter)
        operation.state = STATE_SENT
        operation.data.update({
            "counter": counter,
            "route": ROUTE_BRIDGE,
            "envelopes": plan["envelopes"],
            "bridge_answers": answers,
            "sw": sw,
            "segments": len(plan["envelopes"]),
        })
        operation.data.setdefault("history", []).append([utc_now(), f"sent through the HIL bridge with counter {counter}"])
        lines.append(f"[+] operation {operation.id} sent through the HIL bridge: counter {counter}, "
                     f"{plan['segments']} short message(s); the card answered '{sw}'.")
        packet = None
        if data:
            from SCP80.transport import Transport

            packet_hex = Transport.decode_por(data, None).get("response_packet")
            packet = bytes.fromhex(packet_hex) if packet_hex else None
        if packet is not None:
            lines.extend(self._take_por(operation, card, keyset, packet))
        elif not self._por_asked(keyset):
            operation.state = STATE_DONE
            operation.data["result"] = "delivered; the SPI asks for no PoR."
        elif sw[:2] == "91":
            operation.data["result"] = ("the card holds its proactive command (the PoR by SEND SHORT MESSAGE): the "
                                        "modem fetches it at its next command; import the PoR with POR.")
            lines.append(f"[*] {operation.data['result']}")
        else:
            operation.data["result"] = (f"no PoR in the answer ('{sw}'): import it with POR when it arrives "
                                        "(the bridge fetches no data after '62xx' or '63xx').")
            lines.append(f"[!] Warning: {operation.data['result']}")
        self.store.save_operation(operation)
        return SendOutcome(operation, lines)

    @staticmethod
    def _por_asked(keyset: KeySet) -> bool:
        try:
            return bytes.fromhex(keyset.get("spi"))[1] & 0x03 != 0
        except (ValueError, IndexError):
            return True

    def _check_card(self, card: Card, read: dict[str, str], lines: list[str]) -> Card:
        """Hold the card in the reader to the record: a different EID or ICCID is refused before any packet."""
        eid = str(read.get("eid") or "").upper()
        iccid = str(read.get("iccid") or "").upper()
        if card.eid and eid and eid != card.eid:
            raise PlatformError(f"the card in the reader is EID {eid}, not card {card.name!r} (EID {card.eid}).")
        if card.iccid and iccid and iccid != card.iccid:
            raise PlatformError(f"the profile in the reader is ICCID {iccid}, not card {card.name!r}'s {card.iccid}.")
        changed = False
        if eid and not card.eid:
            card.eid, changed = eid, True
        if iccid and not card.iccid:
            card.iccid, changed = iccid, True
        if changed:
            self.store.update_card(card)
            lines.append(f"[*] card {card.name!r} read: EID {card.eid or '-'}, ICCID {card.iccid or '-'}.")
        return card

    def export(self, operation_id: int) -> SendOutcome:
        """Take the counter and hand the packet out for a route outside the platform.

        The Command Packet (TS 31.115 v19 clause 4.2, without its user data
        header) is what a route that builds its own SMS takes;
        the ENVELOPEs are what a reader takes. The operation waits, SENT,
        for its PoR (``import_por``).
        """
        operation = self.store.operation(operation_id)
        if operation.protocol != PROTOCOL_SCP80 or operation.state != STATE_CREATED:
            raise PlatformError(f"operation {operation.id} is not a CREATED SCP80 operation.")
        card = self.store.card(operation.card_id)
        keyset = self.store.keyset_by_id(operation.keyset_id)
        counter = self._take_counter(card, keyset)
        plan = self._plan(keyset, counter, operation, card.reader)
        self._advance(card, keyset, counter)
        operation.state = STATE_SENT
        operation.data.update({
            "counter": counter,
            "route": ROUTE_EXPORT,
            "envelopes": plan["envelopes"],
            "command_packet": plan["command_packet"],
        })
        operation.data.setdefault("history", []).append([utc_now(), f"exported with counter {counter}"])
        self.store.save_operation(operation)
        lines = [
            f"[+] operation {operation.id} exported: counter {counter}, {plan['segments']} short message(s).",
            f"command packet: {plan['command_packet']}",
        ]
        lines.extend(f"envelope {index}: {apdu}" for index, apdu in enumerate(plan["envelopes"], start=1))
        return SendOutcome(operation, lines)

    def import_por(self, operation_id: int, text: str) -> SendOutcome:
        """Read a PoR that came back over another route: a fetched SEND SHORT MESSAGE ('D0'), a UICC
        acknowledgement (user data opening with the RPI '71'), or SMS-SUBMIT TPDUs separated by spaces."""
        from SCP80.transport import Transport

        operation = self.store.operation(operation_id)
        if operation.protocol != PROTOCOL_SCP80 or operation.state != STATE_SENT:
            raise PlatformError(f"operation {operation.id} is not a SENT SCP80 operation.")
        card = self.store.card(operation.card_id)
        keyset = self.store.keyset_by_id(operation.keyset_id)
        words = str(text or "").replace(",", " ").split()
        try:
            parts = [bytes.fromhex(word) for word in words]
        except ValueError as exc:
            raise PlatformError("the PoR is not hex.") from exc
        if not parts:
            raise PlatformError("no PoR given.")
        packet = None
        if len(parts) == 1 and parts[0][:1] in (b"\xd0", b"\x02"):
            packet_hex = Transport.decode_por(parts[0], None).get("response_packet")
            packet = bytes.fromhex(packet_hex) if packet_hex else None
        if packet is None:
            packet, problem = Transport._submit_response_packet(parts)
            if packet is None:
                raise PlatformError(f"no Response Packet in what was given: {problem}")
        lines = self._take_por(operation, card, keyset, packet)
        self.store.save_operation(operation)
        return SendOutcome(operation, lines)

    def _take_por(self, operation: Operation, card: Card, keyset: KeySet, packet: bytes) -> list[str]:
        opened = por_module.open_response_packet(
            packet, spi=keyset.get("spi"), kic_indicator=keyset.get("kic_indicator"),
            kid_indicator=keyset.get("kid_indicator"), kic=keyset.get("kic"), kid=keyset.get("kid"),
        )
        command_format = None
        if operation.format == scripts.FORMAT_COMPACT:
            command_format = "compact"
        elif operation.format in (scripts.FORMAT_EXPANDED, scripts.FORMAT_INDEFINITE):
            command_format = "expanded"
        decoded = por_module.read_response(opened, command_format)
        security = opened.get("security")
        plain = opened.get("plain")
        result = {
            "security": security,
            "response_packet": plain.hex().upper() if isinstance(plain, (bytes, bytearray)) else None,
            "tar": decoded.get("tar"),
            "cntr": decoded.get("cntr"),
            "status_code": decoded.get("status_code"),
            "status_meaning": decoded.get("status_meaning"),
            "command_count": decoded.get("command_count"),
            "command_sw": decoded.get("command_sw"),
            "command_response": decoded.get("command_response"),
            "r_apdus": decoded.get("r_apdus"),
            "bad_format": decoded.get("bad_format"),
            "error": opened.get("error") or decoded.get("error") or decoded.get("response_data_error"),
        }
        operation.data["por"] = result
        lines = [f"[POR] TAR {result['tar']} CNTR {result['cntr']} status {result['status_code']} "
                 f"({result['status_meaning']}), security {security}."]
        asked_secured = por_module.spi2_checksum(bytes.fromhex(keyset.get("spi"))[1]) != 0
        trusted = security == por_module.VERIFIED or (security == por_module.UNSECURED and not asked_secured)
        counter_suspect = False
        if decoded.get("valid") and por_module.counter_admitted(security, keyset.get("spi"), result["status_code"]):
            eid, iccid, ks, _tar = self.counter_key(card, keyset)
            por_seen = {"valid": True, "tar": result["tar"], "status_code": result["status_code"],
                        "cntr": result["cntr"], "security": security}
            line = self.counters.record_response(eid, iccid, ks, operation.data.get("counter", ""), por_seen)
            if line:
                lines.append(f"[!] Warning: {line}")
            if counter_resync_suggested(por_seen):
                # The same correction for '02' and for the unsecured '06': the operator's, never silent; a PoR
                # that verifies confirms it.
                counter_suspect = unsecured_security_error(por_seen)
                lines.append(f"[*] COUNTERS SET {card.name} {keyset.name} <next counter, 10 hex> (in the GUI: "
                             "Counters -- set) sets the next counter; nothing moves until then, and a PoR that "
                             "verifies confirms it.")
        if security == por_module.FAILED:
            operation.state = STATE_ERROR
            operation.data["error"] = "the PoR's cryptographic checksum does not verify."
        elif (result["cntr"] and int(result["cntr"], 16) != 0 and operation.data.get("counter")
              and result["cntr"] != operation.data["counter"]):
            # TS 102 225 v19 clause 5.2: the PoR's CNTR is a copy of the command's; SGP.02 v4.3 clause 2.4.3 has
            # the platform verify it.
            operation.state = STATE_ERROR
            operation.data["error"] = (f"the PoR echoes CNTR {result['cntr']}, not the {operation.data['counter']} "
                                       "sent.")
        elif result["status_code"] == "00" and not trusted:
            # The SPI asked for a checksum and the card answered success without one: TS 102 225 v19 clause 5.2
            # gives the PoR the security SPI2 asks for, so this one says nothing that can be relied on.
            operation.state = STATE_ERROR
            operation.data["error"] = ("the PoR reports success without the cryptographic checksum the SPI asks "
                                       "for; neither the script's result nor the counter is taken from it.")
        elif result["status_code"] != "00":
            operation.state = STATE_ERROR
            operation.data["error"] = f"PoR status {result['status_code']}: {result['status_meaning']}"
            if counter_suspect:
                operation.data["error"] += " (unsecured, CNTR zero: possibly the counter; see COUNTERS SET)"
        else:
            operation.state, verdict = self._script_verdict(operation, result)
            operation.data["result"] = verdict
        if operation.state == STATE_ERROR:
            lines.append(f"[-] operation {operation.id}: {operation.data.get('error') or operation.data.get('result')}")
        else:
            lines.append(f"[+] operation {operation.id}: {operation.data.get('result')}")
        operation.data.setdefault("history", []).append([utc_now(), f"PoR {result['status_code']} ({security})"])
        return lines

    @staticmethod
    def _script_verdict(operation: Operation, result: dict[str, Any]) -> tuple[str, str]:
        """DONE when every command ran and the last one ended well (TS 102 226 v19 clause 4 item 3)."""
        if operation.kind == scripts.KIND_TRIGGER:
            return STATE_DONE, "trigger taken; the card opens its Administration Session."
        expected = int(operation.data.get("commands") or 0)
        count = result.get("command_count")
        r_apdus = result.get("r_apdus") or []
        if count is None and r_apdus:
            # TS 102 226 v19 Table 5.10a: the indefinite form carries the R-APDUs and no count of its own.
            count = len(r_apdus)
        sw = str(result.get("command_sw") or "")
        if result.get("bad_format"):
            operation.data["error"] = (f"the card found the script badly formatted: Bad format TLV "
                                       f"{result['bad_format']} (TS 102 226 v19 clause 5.2.2).")
            return STATE_ERROR, operation.data["error"]
        if count is None:
            return STATE_DONE, "PoR OK; the card sent no additional data."
        good = len(sw) == 4 and int(sw[:2], 16) in _GOOD_SW1
        if count == expected and good:
            return STATE_DONE, f"{count} of {expected} command(s) run, last status {sw}."
        operation.data["error"] = f"the script stopped: {count} of {expected} command(s) run, last status {sw or '-'}."
        return STATE_ERROR, operation.data["error"]

    # -- SCP81 queue, for the Remote Administration Server ---------------------------

    def scp81_waiting(self, card_id: int) -> list[Operation]:
        return self.store.operations(card_id, states=(STATE_CREATED,), protocol=PROTOCOL_SCP81)

    def scp81_served(self, operation: Operation, session_id: int, uri: str) -> None:
        operation.state = STATE_SENT
        operation.data.update({"session": session_id, "uri": uri})
        operation.data.setdefault("history", []).append([utc_now(), f"served in SCP81 session {session_id}"])
        self.store.save_operation(operation)

    def scp81_result(self, operation_id: int, script_status: str, body: bytes) -> Operation:
        """Close a served SCP81 operation with the card's X-Admin-Script-Status and response string."""
        from SCP80.transport import Transport

        operation = self.store.operation(operation_id)
        decoded: dict[str, Any] = {}
        if body:
            Transport._decode_expanded_response(bytes(body), decoded)
        operation.data["scp81"] = {
            "script_status": script_status,
            "response": bytes(body).hex().upper(),
            "command_count": decoded.get("command_count"),
            "r_apdus": decoded.get("r_apdus"),
            "bad_format": decoded.get("bad_format"),
            "error": decoded.get("response_data_error"),
        }
        if script_status != "ok":
            operation.state = STATE_ERROR
            operation.data["error"] = f"X-Admin-Script-Status {script_status} (GP Amendment B v1.2 clause 3.4.1)."
        elif decoded.get("response_data_error"):
            operation.state = STATE_ERROR
            operation.data["error"] = decoded["response_data_error"]
        else:
            operation.state, verdict = self._script_verdict(operation, decoded)
            operation.data["result"] = verdict
        operation.data.setdefault("history", []).append([utc_now(), f"SCP81 response, status {script_status}"])
        self.store.save_operation(operation)
        return operation

    def scp81_lost(self, operation_id: int, why: str) -> Operation:
        operation = self.store.operation(operation_id)
        operation.state = STATE_ERROR
        operation.data["error"] = why
        operation.data.setdefault("history", []).append([utc_now(), why])
        self.store.save_operation(operation)
        return operation

    def scp81_requeue(self, operation_id: int, why: str) -> None:
        operation = self.store.operation(operation_id)
        operation.state = STATE_CREATED
        operation.data.setdefault("history", []).append([utc_now(), why])
        self.store.save_operation(operation)

    def scp81_polling(self, card_ref: int | str | None = None, *, now: str | None = None) -> list[dict[str, Any]]:
        """The SCP81 key sets with a poll interval: when the domain last opened a session, and whether it is late.

        GP Amendment B v1.2 clause 3.7 lets "an internal event, for example a
        timer" trigger a session; how the card's timer is set is not in the
        Amendment, so the interval is the platform's expectation only.
        """
        import datetime

        moment = datetime.datetime.fromisoformat(now or utc_now())
        card_id = self.store.card(card_ref).id if card_ref not in (None, "") else None
        rows = []
        for keyset in self.store.keysets(card_id):
            interval = int(keyset.data.get("poll_interval") or 0)
            if keyset.protocol != PROTOCOL_SCP81 or interval <= 0:
                continue
            opened = [session.started_at for session in self.store.sessions(keyset.card_id, limit=SESSION_SCAN)
                      if session.keyset_id == keyset.id and session.data.get("tls", {}).get("version")]
            last = max(opened) if opened else ""
            late = (moment - datetime.datetime.fromisoformat(last)).total_seconds() > interval if last else True
            rows.append({"card": keyset.card_id, "keyset": keyset.name, "poll_interval": interval,
                         "last_session": last or None, "overdue": late})
        return rows

    def set_next_counter(self, card_ref: int | str, keyset_ref: int | str, value: str) -> dict[str, Any]:
        """The correction a PoR of '02' (CNTR low, TS 102 225 v19 Table 5) calls for: the key set's next counter.

        Also for an unsecured '06' with CNTR zero, which a card may send for a low counter (clause 4.1 rule 4).
        The operator's, never automatic; a PoR that verifies confirms it. The shell's COUNTERS SET and the
        GUI's Counters -- set both come here.
        """
        card = self.store.card(card_ref)
        keyset = self.store.keyset(card.id, keyset_ref)
        text = str(value or "").strip().upper()
        if len(text) != 10 or any(ch not in "0123456789ABCDEF" for ch in text):
            raise PlatformError("the counter is 5 octets, 10 hexadecimal digits.")
        eid, iccid, ks, tar = self.counter_key(card, keyset)
        self.counters.set_counter(eid, iccid, ks, tar, text)
        return {"card": card.name, "keyset": keyset.name, "tar": tar, "cntr": text}

    # -- reading ---------------------------------------------------------------------

    def counter_entries(self, card_ref: int | str) -> list[dict[str, Any]]:
        card = self.store.card(card_ref)
        if not card.eid or not card.iccid:
            return []
        by_keyset = self.counters.data["cards"].get(card.eid, {}).get(card.iccid, {})
        rows = []
        for keyset, by_tar in sorted(by_keyset.items()):
            for tar, entry in sorted(by_tar.items()):
                rows.append({"keyset": keyset, "tar": tar, **entry})
        return rows

    def describe(self, operation: Operation) -> dict[str, Any]:
        card = self.store.card(operation.card_id)
        try:
            keyset = self.store.keyset_by_id(operation.keyset_id).name
        except StoreError:
            keyset = str(operation.keyset_id)
        return {
            "id": operation.id, "card": card.name, "keyset": keyset, "protocol": operation.protocol,
            "kind": operation.kind, "format": operation.format, "state": operation.state,
            "created_at": operation.created_at, "updated_at": operation.updated_at, **operation.data,
        }
