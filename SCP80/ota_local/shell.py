# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""Shell of the Local OTA platform (``python -m SCP80.ota_local``).

Every verb is a call into ``SCP80.ota_local.service``; the GUI actions and
the MCP shell gate reach the same calls. Values that are key material are
given as ``name=@<file>`` to keep them out of a command line, or typed.
"""

from __future__ import annotations

import argparse
import json
import shlex
import sys
from pathlib import Path
from typing import Any, Callable, Optional

from yggdrasim_common.batch_outcome import BatchOutcome

from SCP80.ota_local import scripts
from SCP80.ota_local.service import OtaPlatform, PlatformError
from SCP80.ota_local.store import (
    FINAL_STATES,
    PENDING_STATES,
    PROTOCOL_SCP80,
    PROTOCOL_SCP81,
    OtaStore,
    StoreError,
)

HELP = """\
Local OTA platform (SCP80: TS 102 225 v19, TS 31.115 v19, TS 102 226 v19; SCP81: GP Amendment B v1.2)

Cards and keys
  CARD ADD <name> [eid=<EID>] [iccid=<ICCID>] [route=reader|bridge|export] [reader=<PC/SC name>]
  CARD LIST | CARD SHOW <card> | CARD SET <card> <field>=<value>... | CARD REMOVE <card> --yes
  KEYSET ADD <card> <name> scp80 domain=<label> tar=<TAR> kic=<hex|@file> kid=<hex|@file>
             [kic_indicator=12] [kid_indicator=12] [spi=1639] [tp_ud_max=140] [sender=82]
  KEYSET ADD <card> <name> scp81 domain=<label> psk_identity=<text> psk=<hex|@file> [kvn=40] [kid=01]
             [aid=<SD AID>] [tls=1.2|1.3|both] [retry_counter=<n>] [retry_delay=<s>] [poll_interval=<s>]
  KEYSET LIST <card> | KEYSET REMOVE <card> <name>

Operations
  QUEUE <card> <keyset> rfm|ram compact|expanded|expanded-indefinite <apdu> [<apdu>...] [--file <script>]
        [--aid <targeted application>] [--note <text>]
  TRIGGER <card> <scp80 keyset> [<scp81 keyset>] [host=<IP>] [port=<n>] [uri=<path>] [http_host=<name>]
        [agent=<X-Admin-From>] [retry=<counter>,<delay s>]
  PARAMS <card> <scp80 keyset> <scp81 keyset> [host=...] [port=...] [uri=...] [http_host=...] [agent=...]
        [retry=<counter>,<delay s>] [inactivity=<s>]   (queues a RAM STORE DATA '85', clause 3.8)
  OPS [<card>] [all|pending|done] [--json] | OP <id> [--json] | PREVIEW <id> | CANCEL <id>
  SEND <id> | SEND NEXT <card>     deliver over the card's reader (PC/SC by name, or the simulated card),
                                   or, route=bridge, through a live HIL bridge's ENVELOPE injection
  EXPORT <id>                      the Command Packet and ENVELOPEs for another route; then POR
  POR <id> <hex> [<hex>...]        a PoR that came back: SEND SHORT MESSAGE, acknowledgement or SMS-SUBMITs
  COUNTERS <card>                  the counters of the card's EID and ICCID per key set and TAR
  COUNTERS SET <card> <keyset> <next counter>   after a PoR of CNTR low ('02'), or an unsecured '06'

SCP81 Remote Administration Server
  SERVE start [host=127.0.0.1] [port=8443] [tls=1.2|1.3|both] | SERVE stop | SERVE info
  SESSIONS [<card>] [--json]

  HELP | EXIT
"""

_VERBS = ("CARD", "KEYSET", "QUEUE", "TRIGGER", "PARAMS", "OPS", "OP", "PREVIEW", "CANCEL", "SEND", "EXPORT",
          "POR", "COUNTERS", "SERVE", "SESSIONS", "HELP", "EXIT", "QUIT", "Q")


def _pairs(words: list[str]) -> tuple[dict[str, str], list[str]]:
    values: dict[str, str] = {}
    rest: list[str] = []
    for word in words:
        if "=" in word and not word.startswith("--"):
            key, value = word.split("=", 1)
            if value.startswith("@"):
                try:
                    value = Path(value[1:]).expanduser().read_text(encoding="utf-8").strip()
                except OSError as error:
                    raise PlatformError(f"{key}: cannot read {value[1:]}: {error}") from error
            values[key.strip().lower()] = value
        else:
            rest.append(word)
    return values, rest


def _option(words: list[str], name: str) -> tuple[Optional[str], list[str]]:
    if name not in words:
        return None, words
    index = words.index(name)
    if index + 1 >= len(words):
        raise PlatformError(f"{name} needs a value.")
    return words[index + 1], words[:index] + words[index + 2:]


def _session_parameters(values: dict[str, str], tls_keys: Any = None) -> scripts.SessionParameters:
    parameters = scripts.SessionParameters(
        ras_host=values.get("host", ""), ras_port=int(values.get("port", "0") or 0),
        http_host=values.get("http_host", ""), agent_id=values.get("agent", ""), uri=values.get("uri", ""),
    )
    if tls_keys is not None:
        parameters.psk_identity = tls_keys.get("psk_identity")
        parameters.kvn = int(tls_keys.data.get("kvn", 0x40))
        parameters.kid = int(tls_keys.data.get("kid", 1))
        if tls_keys.data.get("retry_counter") is not None:
            parameters.retry_counter = int(tls_keys.data["retry_counter"])
            parameters.retry_delay = int(tls_keys.data.get("retry_delay") or 0)
    if values.get("retry"):
        counter, _, delay = values["retry"].partition(",")
        parameters.retry_counter = int(counter)
        parameters.retry_delay = int(delay or 0)
    if values.get("inactivity"):
        parameters.inactivity_timeout = int(values["inactivity"])
    return parameters


class OtaLocalShell:
    def __init__(self, platform: OtaPlatform | None = None, *, reader: str = "") -> None:
        self.platform = platform if platform is not None else OtaPlatform(OtaStore.default())
        self.reader = reader
        self._handlers: dict[str, Callable[[list[str]], Optional[bool]]] = {
            "CARD": self.do_card, "KEYSET": self.do_keyset, "QUEUE": self.do_queue, "TRIGGER": self.do_trigger,
            "PARAMS": self.do_params, "OPS": self.do_ops, "OP": self.do_op, "PREVIEW": self.do_preview,
            "CANCEL": self.do_cancel, "SEND": self.do_send, "EXPORT": self.do_export, "POR": self.do_por,
            "COUNTERS": self.do_counters, "SERVE": self.do_serve, "SESSIONS": self.do_sessions,
            "HELP": self.do_help,
        }

    # -- dispatch ----------------------------------------------------------------

    def execute(self, line: str) -> bool:
        """Run one command line; False ends the shell."""
        try:
            words = shlex.split(line)
        except ValueError as error:
            print(f"[!] {error}")
            return True
        if not words:
            return True
        verb = words[0].upper()
        if verb in ("EXIT", "QUIT", "Q"):
            return False
        handler = self._handlers.get(verb)
        if handler is None:
            print(f"[!] unknown command {words[0]}; HELP lists them.")
            return True
        try:
            handler(words[1:])
        except (PlatformError, StoreError, scripts.ScriptError, ValueError) as error:
            print(f"[!] {error}")
        return True

    def run_line(self, line: str) -> bool:
        from yggdrasim_common.command_log import run_with_command_log

        return run_with_command_log(line, self.execute, shell="ota_local", refused=True)

    def run_commands(self, cmd_line: str) -> bool:
        outcome = BatchOutcome()
        for command in [part.strip() for part in str(cmd_line or "").split(";") if part.strip()]:
            with outcome.command(command):
                keep = self.run_line(command)
            if keep is False:
                break
        return outcome.ok

    def run(self) -> None:
        print("Local OTA platform; HELP lists the commands.")
        while True:
            try:
                line = input("ota-local> ")
            except (EOFError, KeyboardInterrupt):
                print()
                return
            if not self.run_line(line):
                return

    # -- verbs -----------------------------------------------------------------------

    def do_help(self, words: list[str]) -> None:
        print(HELP)

    def do_card(self, words: list[str]) -> None:
        if not words:
            raise PlatformError("CARD ADD | LIST | SHOW | SET | REMOVE.")
        sub = words[0].upper()
        values, rest = _pairs(words[1:])
        if sub == "ADD":
            if not rest:
                raise PlatformError("CARD ADD <name> [eid=] [iccid=] [route=] [reader=].")
            card = self.platform.add_card(rest[0], eid=values.get("eid", ""), iccid=values.get("iccid", ""),
                                          route=values.get("route", "reader"),
                                          reader=values.get("reader", self.reader))
            print(f"[+] card {card.id} {card.name!r} added.")
        elif sub == "LIST":
            cards = self.platform.store.cards()
            if not cards:
                print("[*] no card.")
            for card in cards:
                pending = len(self.platform.store.operations(card.id, states=PENDING_STATES))
                print(f"card {card.id} {card.name}: EID {card.eid or '-'}, ICCID {card.iccid or '-'}, "
                      f"route {card.route}{' (' + card.reader + ')' if card.reader else ''}, {pending} pending")
        elif sub == "SHOW":
            card = self.platform.store.card(rest[0] if rest else "")
            print(json.dumps({"card": card.__dict__, "keysets": [self._keyset_view(k) for k in
                                                                 self.platform.store.keysets(card.id)]}, indent=2))
        elif sub == "SET":
            card = self.platform.set_card(rest[0] if rest else "", **values)
            print(f"[+] card {card.id} {card.name!r}: EID {card.eid or '-'}, ICCID {card.iccid or '-'}, "
                  f"route {card.route}, reader {card.reader or '-'}.")
        elif sub == "REMOVE":
            if "--yes" not in rest:
                raise PlatformError("CARD REMOVE <card> --yes: its key sets and operations go with it.")
            card = self.platform.store.card(rest[0])
            self.platform.store.remove_card(card.id)
            print(f"[+] card {card.name!r} removed.")
        else:
            raise PlatformError(f"CARD {sub}? ADD | LIST | SHOW | SET | REMOVE.")

    @staticmethod
    def _keyset_view(keyset: Any) -> dict[str, Any]:
        data = {key: ("(set)" if key in ("kic", "kid", "psk") and value else value)
                for key, value in keyset.data.items()}
        if keyset.protocol == PROTOCOL_SCP81:
            data["kid"] = keyset.data.get("kid")
        return {"id": keyset.id, "name": keyset.name, "protocol": keyset.protocol, "domain": keyset.domain, **data}

    def do_keyset(self, words: list[str]) -> None:
        if not words:
            raise PlatformError("KEYSET ADD | LIST | REMOVE.")
        sub = words[0].upper()
        values, rest = _pairs(words[1:])
        if sub == "ADD":
            if len(rest) < 3:
                raise PlatformError("KEYSET ADD <card> <name> scp80|scp81 <field>=<value>...")
            card, name, protocol = rest[0], rest[1], rest[2].lower()
            domain = values.pop("domain", "")
            if protocol == PROTOCOL_SCP80:
                keyset = self.platform.put_scp80_keyset(card, name, domain=domain, **values)
            elif protocol == PROTOCOL_SCP81:
                for key in ("kvn", "kid"):
                    if key in values:
                        values[key] = int(values[key], 16)
                for key in ("retry_counter", "retry_delay", "poll_interval"):
                    if key in values:
                        values[key] = int(values[key])
                keyset = self.platform.put_scp81_keyset(card, name, domain=domain, **values)
            else:
                raise PlatformError("the protocol is scp80 or scp81.")
            print(f"[+] key set {keyset.name!r} ({keyset.protocol}, {keyset.domain or 'no domain'}) on card "
                  f"{keyset.card_id}.")
        elif sub == "LIST":
            card = self.platform.store.card(rest[0] if rest else "")
            for keyset in self.platform.store.keysets(card.id):
                view = self._keyset_view(keyset)
                if keyset.protocol == PROTOCOL_SCP80:
                    print(f"{keyset.name}: scp80 {keyset.domain}, TAR {view['tar']}, SPI {view['spi']}, "
                          f"KIc {view['kic_indicator']}, KID {view['kid_indicator']}")
                else:
                    print(f"{keyset.name}: scp81 {keyset.domain}, PSK Identity {view['psk_identity']!r}, "
                          f"key {int(view['kvn']):02X}/{int(view['kid']):02X}, TLS {view['tls']}")
        elif sub == "REMOVE":
            card = self.platform.store.card(rest[0] if rest else "")
            self.platform.store.remove_keyset(self.platform.store.keyset(card.id, rest[1] if len(rest) > 1 else ""))
            print("[+] key set removed.")
        else:
            raise PlatformError(f"KEYSET {sub}? ADD | LIST | REMOVE.")

    def do_queue(self, words: list[str]) -> None:
        path, words = _option(words, "--file")
        aid, words = _option(words, "--aid")
        note, words = _option(words, "--note")
        if len(words) < 4:
            raise PlatformError("QUEUE <card> <keyset> rfm|ram <format> <apdu>... [--file <script>].")
        card, keyset, kind, fmt = words[0], words[1], words[2].lower(), words[3].lower()
        text = "\n".join(words[4:])
        if path:
            text = Path(path).expanduser().read_text(encoding="utf-8") + "\n" + text
        operation = self.platform.queue(card, keyset, kind=kind, fmt=fmt, script_text=text,
                                        target_aid=aid or "", note=note or "")
        print(f"[+] operation {operation.id} queued: {operation.protocol} {kind} {fmt}, "
              f"{operation.data['commands']} command(s), secured data {len(operation.data['secured']) // 2} octets.")
        for warning in operation.data.get("warnings", []):
            print(f"[!] Warning: {warning}")

    def do_trigger(self, words: list[str]) -> None:
        values, rest = _pairs(words)
        if len(rest) < 2:
            raise PlatformError("TRIGGER <card> <scp80 keyset> [<scp81 keyset>] [parameters].")
        card = self.platform.store.card(rest[0])
        tls_keys = self.platform.store.keyset(card.id, rest[2]) if len(rest) > 2 else None
        parameters = _session_parameters(values, tls_keys)
        operation = self.platform.queue_trigger(card.id, rest[1], parameters=parameters)
        print(f"[+] operation {operation.id} queued: Administration Session Triggering Message "
              f"{operation.data['secured']}.")

    def do_params(self, words: list[str]) -> None:
        values, rest = _pairs(words)
        if len(rest) < 3:
            raise PlatformError("PARAMS <card> <scp80 keyset> <scp81 keyset> [parameters].")
        card = self.platform.store.card(rest[0])
        tls_keys = self.platform.store.keyset(card.id, rest[2])
        apdu = scripts.store_session_parameters_apdu(_session_parameters(values, tls_keys))
        operation = self.platform.queue(card.id, rest[1], kind=scripts.KIND_RAM, fmt=scripts.FORMAT_EXPANDED,
                                        script_text=apdu.hex().upper(),
                                        note="STORE DATA '85': Administration Session Parameters (clause 3.8)")
        print(f"[+] operation {operation.id} queued: STORE DATA {apdu.hex().upper()}.")

    def _ops(self, card: Optional[str], which: str) -> list[Any]:
        states = {"pending": PENDING_STATES, "done": FINAL_STATES, "all": ()}.get(which, PENDING_STATES)
        card_id = self.platform.store.card(card).id if card else None
        return self.platform.store.operations(card_id, states=states)

    def do_ops(self, words: list[str]) -> None:
        as_json = "--json" in words
        words = [word for word in words if word != "--json"]
        which = "pending"
        card = None
        for word in words:
            if word.lower() in ("all", "pending", "done"):
                which = word.lower()
            else:
                card = word
        operations = self._ops(card, which)
        if as_json:
            print(json.dumps([self.platform.describe(op) for op in operations], indent=2))
            return
        if not operations:
            print(f"[*] no {which} operation.")
        for operation in operations:
            view = self.platform.describe(operation)
            print(f"op {operation.id} {view['card']}/{view['keyset']} {operation.protocol} {operation.kind} "
                  f"{operation.format}: {operation.state}"
                  + (f", counter {view['counter']}" if view.get("counter") else "")
                  + (f", {view.get('result') or view.get('error')}" if view.get("result") or view.get("error") else ""))

    def do_op(self, words: list[str]) -> None:
        if not words:
            raise PlatformError("OP <id>.")
        view = self.platform.describe(self.platform.store.operation(int(words[0])))
        print(json.dumps(view, indent=2))

    def do_preview(self, words: list[str]) -> None:
        if not words:
            raise PlatformError("PREVIEW <id>.")
        plan = self.platform.preview(int(words[0]))
        plan.pop("config", None)
        print(json.dumps(plan, indent=2))

    def do_cancel(self, words: list[str]) -> None:
        if not words:
            raise PlatformError("CANCEL <id>.")
        operation = self.platform.cancel(int(words[0]))
        print(f"[+] operation {operation.id} canceled.")

    def do_send(self, words: list[str]) -> None:
        if not words:
            raise PlatformError("SEND <id> | SEND NEXT <card>.")
        if words[0].upper() == "NEXT":
            operation = self.platform.next_scp80(words[1] if len(words) > 1 else "")
            if operation is None:
                print("[*] no SCP80 operation waits for that card.")
                return
            operation_id = operation.id
        else:
            operation_id = int(words[0])
        outcome = self.platform.send(operation_id)
        for line in outcome.lines:
            print(line)

    def do_export(self, words: list[str]) -> None:
        if not words:
            raise PlatformError("EXPORT <id>.")
        for line in self.platform.export(int(words[0])).lines:
            print(line)

    def do_por(self, words: list[str]) -> None:
        if len(words) < 2:
            raise PlatformError("POR <id> <hex>...")
        for line in self.platform.import_por(int(words[0]), " ".join(words[1:])).lines:
            print(line)

    def do_counters(self, words: list[str]) -> None:
        if words and words[0].upper() == "SET":
            # The correction a PoR of status '02' (CNTR low, TS 102 225 v19 Table 5) calls for: the next counter;
            # also an unsecured '06' with CNTR zero, which a card may send for a low counter (clause 4.1 rule 4).
            if len(words) < 4:
                raise PlatformError("COUNTERS SET <card> <keyset> <next counter, 10 hex>.")
            row = self.platform.set_next_counter(words[1], words[2], words[3])
            print(f"[+] key set {row['keyset']} TAR {row['tar']}: next counter {row['cntr']}.")
            return
        card = self.platform.store.card(words[0] if words else "")
        rows = self.platform.counter_entries(card.id)
        if not rows:
            print(f"[*] no counter for card {card.name!r} (EID {card.eid or '-'}, ICCID {card.iccid or '-'}).")
        for row in rows:
            print(f"key set {row['keyset']} TAR {row['tar']}: next {row['cntr']}, confirmed "
                  f"{row.get('card_cntr') or '-'}, last status {row.get('status') or '-'} ({row.get('source')})")

    def do_serve(self, words: list[str]) -> None:
        from SCP80.ota_local import scp81

        values, rest = _pairs(words)
        sub = (rest[0] if rest else "info").upper()
        if sub == "START":
            status = scp81.start_background(values.get("host", "127.0.0.1"),
                                            int(values.get("port", scp81.DEFAULT_PORT)), values.get("tls", "both"))
            print(f"[+] Remote Administration Server on {status['host']}:{status['port']} (pid {status['pid']}, "
                  f"TLS {status['tls']}).")
        elif sub == "STOP":
            print("[+] server stopped." if scp81.stop_background() else "[*] no server runs.")
        elif sub in ("INFO", "STATUS"):
            status = scp81.read_status()
            print("[*] no server runs." if status is None else
                  f"[*] server on {status['host']}:{status['port']} (pid {status['pid']}, TLS {status['tls']}, "
                  f"since {status['started_at']}).")
        else:
            raise PlatformError("SERVE start | stop | info.")

    def do_sessions(self, words: list[str]) -> None:
        as_json = "--json" in words
        words = [word for word in words if word != "--json"]
        card_id = self.platform.store.card(words[0]).id if words else None
        sessions = self.platform.store.sessions(card_id)
        if as_json:
            print(json.dumps({"sessions": [session.__dict__ for session in sessions],
                              "polling": self.platform.scp81_polling(words[0] if words else None)}, indent=2))
            return
        for row in self.platform.scp81_polling(words[0] if words else None):
            state = "overdue" if row["overdue"] else "on time"
            print(f"key set {row['keyset']} of card {row['card']}: polls every {row['poll_interval']} s, last session "
                  f"{row['last_session'] or 'none'}, {state}")
        if not sessions:
            print("[*] no SCP81 session.")
        for session in sessions:
            notes = session.data.get("notes") or []
            print(f"session {session.id} card {session.card_id or '-'} identity {session.identity!r}: "
                  f"{session.ending or 'open'}, {session.data.get('requests', 0)} request(s), served "
                  f"{session.data.get('served') or []}, resumes {session.data.get('resumes', 0)}"
                  + (f"; {notes[-1]}" if notes else ""))


def run_standalone(argv: Optional[list[str]] = None) -> None:
    parser = argparse.ArgumentParser(description="Local OTA platform shell (SCP80 and SCP81)")
    parser.add_argument("--cmd", type=str, help="Semicolon-separated commands for non-interactive execution")
    parser.add_argument("--stdin", action="store_true", help="Read newline-separated commands from stdin")
    parser.add_argument("--reader", type=str, default="",
                        help="Reader a new card takes by default: an exact PC/SC reader name or a Remote Lab name.")
    from yggdrasim_common.esim_port_args import FAMILY_PROFILE, add_esim_port_arguments, shell_startup

    add_esim_port_arguments(parser, family=FAMILY_PROFILE)
    args = parser.parse_args(argv)
    # A card on an eSIM port: every card this shell opens goes through that port of the card session.
    shell_startup(args, parser, family=FAMILY_PROFILE, reader_name=str(args.reader or ""))
    shell = OtaLocalShell(reader=args.reader)
    if args.cmd or args.stdin:
        text = args.cmd
        if args.stdin:
            text = "; ".join(line.strip() for line in sys.stdin.read().splitlines()
                             if line.strip() and not line.strip().startswith("#"))
        if not shell.run_commands(text):
            sys.exit(1)
        return
    shell.run()
