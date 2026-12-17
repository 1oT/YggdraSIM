# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
"""The eSIM port options of the card shells, the port picker, the banner line and the PORT verbs.

A card with several enabled profiles (SGP.22 v3.1 §2.12, Multiple Enabled Profiles) is
reached on its eSIM Ports, one Logical SIM Interface each (TS 102 221 v18.4 §11.1.25).
Every card shell takes:

* ``--esim-port {N|isdr|ask}``: the port of the card session (yggdrasim_common/esim_ports.py)
  the shell runs on; ``isdr`` is the ISD-R wherever the mode puts it; ``ask`` shows the
  picker. Without the flag a shell runs as it always did, on the card's default interface.
* ``--mep-preagreed MODE:LSIS``: a configuration agreed outside TS 102 221 (its §7.5), used
  in place of configure LSIs; ``A1:3`` is MEP-A1 with three LSIs.
* ``--mep-modes A1,A2,B``: the MEP modes proposed in configure LSIs, in order of preference
  (SGP.22 v3.1 §3.4.1.1, Table 6d).

The flags are mirrored into the process environment, as ``remote_card_args`` does for the
relay, so ``create_card_connection`` takes them wherever the shell opens the card.
"""
from __future__ import annotations

import argparse
import os
import sys
from typing import Any, Callable, Iterable

ESIM_PORT_ENV = "YGGDRASIM_ESIM_PORT"
MEP_PREAGREED_ENV = "YGGDRASIM_MEP_PREAGREED"
MEP_MODES_ENV = "YGGDRASIM_MEP_MODES"

ASK = "ask"
FAMILY_ESIM = "esim"  # the eSIM Management shells: SCP11 live, local access, eIM local
FAMILY_PROFILE = "profile"  # the profile shells: SCP03, SCP80, the local OTA shell, the APDU shells

_MODE_NAMES = {"A1": 0x01, "MEP-A1": 0x01, "A2": 0x02, "MEP-A2": 0x02, "B": 0x03, "MEP-B": 0x03}

DEST_ESIM_PORT = "esim_port"
DEST_MEP_PREAGREED = "mep_preagreed"
DEST_MEP_MODES = "mep_modes"


def add_esim_port_arguments(parser: argparse.ArgumentParser, *, family: str = FAMILY_PROFILE) -> Any:
    """Register ``--esim-port``, ``--mep-preagreed`` and ``--mep-modes`` on *parser*."""
    group = parser.add_argument_group("eSIM ports (Multiple Enabled Profiles)")
    default_text = "the ISD-R" if family == FAMILY_ESIM else "a port you name"
    group.add_argument(
        "--esim-port",
        dest=DEST_ESIM_PORT,
        default=None,
        metavar="{N|isdr|ask}",
        help=(
            "Run on eSIM port N of a card with several enabled profiles (one LSI per port, "
            "TS 102 221 MANAGE LSI), on the ISD-R ('isdr'), or choose from a list ('ask'). "
            f"Without it the shell uses the card's default interface; on an MEP card this shell wants {default_text}."
        ),
    )
    group.add_argument(
        "--mep-preagreed",
        dest=DEST_MEP_PREAGREED,
        default=None,
        metavar="MODE:LSIS",
        help="A pre-agreed LSI configuration (A1:3, A2:3, B:2) in place of configure LSIs; not checked against the card.",
    )
    group.add_argument(
        "--mep-modes",
        dest=DEST_MEP_MODES,
        default=None,
        metavar="A1,A2,B",
        help="The MEP modes proposed in configure LSIs, in order of preference (default A1,A2,B).",
    )
    return group


def parse_mep_modes(text: str) -> tuple[int, ...]:
    """'A1,B' -> (0x01, 0x03); an unknown name or a repeat raises ValueError."""
    modes: list[int] = []
    for item in str(text or "").replace(" ", "").split(","):
        if len(item) == 0:
            continue
        mode = _MODE_NAMES.get(item.upper())
        if mode is None:
            raise ValueError(f"MEP mode {item!r}: give A1, A2 or B (SGP.22 v3.1 Table 6d)")
        if mode in modes:
            raise ValueError(f"MEP mode {item!r} named twice")
        modes.append(mode)
    if len(modes) == 0:
        raise ValueError("--mep-modes names no mode")
    return tuple(modes)


def _check_port_text(text: str) -> str:
    from yggdrasim_common.esim_ports import parse_esim_port

    cleaned = str(text).strip().lower()
    if cleaned == ASK:
        return ASK
    port = parse_esim_port(cleaned)
    return "" if port is None else str(port)


def apply_esim_port_arguments(
    namespace: argparse.Namespace,
    *,
    environment: dict[str, str] | None = None,
    parser: argparse.ArgumentParser | None = None,
) -> dict[str, str]:
    """Check the parsed flags and mirror them into the environment; a bad value is a parser error.

    Returns the values in effect (``port``, ``preagreed``, ``modes``), from the flag or an
    inherited environment entry. An empty flag value clears the entry.
    """
    from yggdrasim_common.esim_ports import parse_preagreed

    env = environment if environment is not None else os.environ
    checks: tuple[tuple[str, str, Callable[[str], Any]], ...] = (
        (DEST_ESIM_PORT, ESIM_PORT_ENV, _check_port_text),
        (DEST_MEP_PREAGREED, MEP_PREAGREED_ENV, parse_preagreed),
        (DEST_MEP_MODES, MEP_MODES_ENV, parse_mep_modes),
    )
    for dest, env_name, check in checks:
        value = getattr(namespace, dest, None)
        if value is None:
            continue
        cleaned = str(value).strip()
        if len(cleaned) == 0:
            env.pop(env_name, None)
            continue
        try:
            check(cleaned)
        except ValueError as error:
            flag = "--" + dest.replace("_", "-")
            if parser is not None:
                parser.error(f"{flag}: {error}")
            raise
        env[env_name] = cleaned
    return {
        "port": str(env.get(ESIM_PORT_ENV, "")),
        "preagreed": str(env.get(MEP_PREAGREED_ENV, "")),
        "modes": str(env.get(MEP_MODES_ENV, "")),
    }


def env_esim_port(environment: dict[str, str] | None = None) -> int | str | None:
    """The port the environment asks for; ``None`` when none is set or it says 'ask' (the shell resolves that)."""
    from yggdrasim_common.esim_ports import parse_esim_port

    env = environment if environment is not None else os.environ
    text = str(env.get(ESIM_PORT_ENV, "")).strip()
    if len(text) == 0 or text.lower() == ASK:
        return None
    return parse_esim_port(text)


def env_wants_ask(environment: dict[str, str] | None = None) -> bool:
    env = environment if environment is not None else os.environ
    return str(env.get(ESIM_PORT_ENV, "")).strip().lower() == ASK


def env_preagreed(environment: dict[str, str] | None = None) -> str:
    env = environment if environment is not None else os.environ
    return str(env.get(MEP_PREAGREED_ENV, "")).strip()


def env_modes(environment: dict[str, str] | None = None) -> tuple[int, ...] | None:
    env = environment if environment is not None else os.environ
    text = str(env.get(MEP_MODES_ENV, "")).strip()
    return parse_mep_modes(text) if len(text) > 0 else None


def set_env_esim_port(port: int | str, environment: dict[str, str] | None = None) -> None:
    env = environment if environment is not None else os.environ
    env[ESIM_PORT_ENV] = str(port)


def shell_startup(
    namespace: argparse.Namespace,
    parser: argparse.ArgumentParser | None,
    *,
    family: str,
    reader_name: str = "",
    reader_index: int = 0,
    out: Callable[[str], None] = print,
) -> Any:
    """The flags of a card shell at its start: mirrored into the environment, 'ask' answered with the
    picker, and, when a port is set, the card session begun and its banner line printed.

    Returns the connection opened for the banner (a port view; a single-interface card's raw
    connection is released again), or None when no port is asked. A port the card cannot give
    stops the shell with the reason.
    """
    apply_esim_port_arguments(namespace, parser=parser)
    resolve_ask(family=family, reader_index=reader_index, reader_name=reader_name, out=out)
    port = env_esim_port()
    if port is None:
        return None
    from yggdrasim_common.card_backend import create_card_connection
    from yggdrasim_common.esim_ports import EsimPortError, port_view_of

    try:
        connection = create_card_connection(reader_index=reader_index, reader_name=reader_name, esim_port=port)
    except EsimPortError as error:
        raise SystemExit(f"--esim-port {port}: {error}") from error
    view = port_view_of(connection)
    if view is None:
        try:
            connection.disconnect()
        except Exception:  # noqa: BLE001 - the shell opens its own connection next
            pass
        out("eSIM port: single interface")
        return None
    line = banner_line(view)
    if line:
        out(line)
    return view


def split_profile_state_options(arguments: Iterable[str]) -> tuple[list[str], int | None, bool | None]:
    """ENABLE-PROFILE / DISABLE-PROFILE words: the rest, ``port=N`` (the Target Port) and
    ``refresh=yes|no`` (the refreshFlag), as SGP.22 v3.1 §5.7.16 and §5.7.17 name them."""
    from yggdrasim_common.esim_ports import parse_esim_port

    rest: list[str] = []
    port: int | None = None
    refresh: bool | None = None
    for word in arguments:
        key, _, value = str(word).partition("=")
        lowered = key.strip().lower()
        if lowered == "port" and value:
            parsed = parse_esim_port(value)
            if not isinstance(parsed, int):
                raise ValueError("port=N names an eSIM Port number")
            port = parsed
        elif lowered == "refresh" and value:
            if value.strip().lower() not in ("yes", "no", "true", "false", "1", "0"):
                raise ValueError("refresh=yes|no")
            refresh = value.strip().lower() in ("yes", "true", "1")
        else:
            rest.append(str(word))
    return rest, port, refresh


# -- picker and banner ------------------------------------------------------------------------


def _mode_text(status: dict[str, Any]) -> str:
    lsi = str(status.get("lsi", ""))
    mode = str(status.get("mode", "") or "SEP")
    if lsi == "pre-agreed":
        return f"{mode} (pre-agreed, not checked)"
    if lsi == "agreed":
        return f"{mode} (agreed)"
    if lsi == "refused":
        return f"LSIs refused: {status.get('reason', '')}".rstrip(": ")
    return mode


def picker_lines(status: dict[str, Any], *, family: str = FAMILY_PROFILE) -> list[str]:
    """One line per port of the card session, then the ISD-R line for the eSIM Management shells."""
    if str(status.get("lsi", "")) not in ("agreed", "pre-agreed"):
        return ["  0) single interface" + (f" ({_mode_text(status)})" if status.get("lsi") == "refused" else "")]
    by_port = {int(row["port"]): row for row in status.get("ports", [])}
    lines: list[str] = []
    for port in range(0, int(status.get("highest_lsi", 0)) + 1):
        row = by_port.get(port, {})
        iccid = str(row.get("iccid", "")) or "no profile"
        name = str(row.get("name", ""))
        cat = "yes" if row.get("cat_initialised") else "no"
        lines.append(f"  {port}) port {port}  {iccid}  {name}  CAT {cat}".replace("    ", "  "))
    if family == FAMILY_ESIM:
        lines.append(f"  i) ISD-R (port {int(status.get('isdr', {}).get('command_port', 0))})")
    return lines


def banner_line(connection: Any) -> str:
    """The line under the reader line: the port, the mode and the port's profile; '' off a card session."""
    from yggdrasim_common.esim_ports import IsdrView, port_view_of

    view = port_view_of(connection)
    if view is None:
        return "eSIM port: single interface" if env_esim_port() is not None or env_wants_ask() else ""
    status = view.esim_session.status()
    if str(status.get("lsi", "")) not in ("agreed", "pre-agreed"):
        return f"eSIM port: single interface | {_mode_text(status)}"
    if isinstance(view, IsdrView):
        return f"eSIM port: ISD-R via port {view.command_port} | {_mode_text(status)}"
    port = int(view.esim_port)
    parts = [f"eSIM port: {port} of 0-{int(status.get('highest_lsi', 0))}", _mode_text(status)]
    for row in status.get("ports", []):
        if int(row.get("port", -1)) == port and len(str(row.get("iccid", ""))) > 0:
            parts.append(f"ICCID {row['iccid']}")
            if len(str(row.get("name", ""))) > 0:
                parts.append(str(row["name"]))
    return " | ".join(parts)


def choose_port(
    status: dict[str, Any],
    *,
    family: str,
    interactive: bool | None = None,
    input_func: Callable[[str], str] = input,
    out: Callable[[str], None] = print,
) -> int | str:
    """The picker: a port number or 'isdr'. Without a terminal the eSIM Management shells take the
    ISD-R and the profile shells stop with the list."""
    from yggdrasim_common.esim_ports import ISDR_PORT

    if str(status.get("lsi", "")) not in ("agreed", "pre-agreed"):
        return ISDR_PORT if family == FAMILY_ESIM else 0
    lines = picker_lines(status, family=family)
    if interactive is None:
        interactive = bool(getattr(sys.stdin, "isatty", lambda: False)())
    if interactive is False:
        if family == FAMILY_ESIM:
            return ISDR_PORT
        raise SystemExit("\n".join(["eSIM ports of this card:", *lines, "choose one with --esim-port"]))
    out("eSIM ports of this card:")
    for line in lines:
        out(line)
    highest = int(status.get("highest_lsi", 0))
    for _attempt in range(5):
        answer = str(input_func("eSIM port> ")).strip().lower()
        if answer in ("i", ISDR_PORT) and family == FAMILY_ESIM:
            return ISDR_PORT
        if answer.isdigit() and 0 <= int(answer) <= highest:
            return int(answer)
        out(f"[!] give a port 0-{highest}" + (" or i" if family == FAMILY_ESIM else ""))
    raise SystemExit("no eSIM port chosen")


def resolve_ask(
    *,
    family: str,
    reader_index: int = 0,
    reader_name: str = "",
    interactive: bool | None = None,
    input_func: Callable[[str], str] = input,
    out: Callable[[str], None] = print,
) -> int | str | None:
    """When the environment says 'ask': begin the card session, read the port list, show the picker,
    and put the choice into the environment. Returns the choice; None when nothing was asked."""
    if env_wants_ask() is False:
        return None
    from yggdrasim_common.card_backend import create_card_connection
    from yggdrasim_common.esim_ports import ISDR_PORT, port_view_of, read_port_list

    connection = create_card_connection(reader_index=reader_index, reader_name=reader_name, esim_port=ISDR_PORT)
    view = port_view_of(connection)
    if view is None:
        choice: int | str = ISDR_PORT if family == FAMILY_ESIM else 0
        out("eSIM port: single interface (the card's ATR offers no LSIs)")
    else:
        try:
            read_port_list(view)
        except Exception as error:  # noqa: BLE001 - the picker still lists the ports
            out(f"[*] eSIM ports: profile list not read ({error})")
        choice = choose_port(view.esim_session.status(), family=family, interactive=interactive,
                             input_func=input_func, out=out)
    set_env_esim_port(choice)
    return choice


# -- PORTS and PORT ---------------------------------------------------------------------------

PORT_VERB_USAGE = "PORTS | PORT <n> | PORT RESET"
PORT_VERB_HELP = {
    "PORTS": {
        "usage": "PORTS",
        "summary": "List the eSIM ports of the card session (one LSI per port; SGP.22 MEP).",
        "examples": ["PORTS"],
    },
    "PORT": {
        "usage": "PORT <n>|RESET",
        "summary": "Move this shell to eSIM port n, or reset the current port's LSE (MANAGE LSI reset LSE).",
        "examples": ["PORT 1", "PORT RESET"],
    },
}


def port_verb(
    command: str,
    argument: str,
    connection: Any,
    *,
    switch_to: Callable[[int | str], Any] | None,
    family: str = FAMILY_PROFILE,
) -> list[str]:
    """Run PORTS, PORT <n> or PORT RESET against the shell's current connection; the lines to print.

    *switch_to* moves the shell to another port (a new port view; the old port's state stays
    with its view) and returns the new connection.
    """
    from yggdrasim_common.esim_ports import ISDR_PORT, EsimPortError, parse_esim_port, port_view_of

    verb = command.strip().upper()
    view = port_view_of(connection)
    if verb == "PORTS":
        if view is None:
            return ["  0) single interface"]
        notes: list[str] = []
        try:
            # The profiles on the ports, read again through the ISD-R ('9F24', SGP.22 v3.1 §5.7.15).
            # Under MEP-B the ISD-R shares a port with a Profile, so a profile shell does not
            # select it under its own feet; MEP-A keeps the ISD-R on port 0, which holds no Profile.
            from yggdrasim_common.esim_ports import MEP_B, IsdrView, read_port_list

            if isinstance(view, IsdrView):
                read_port_list(view)
            elif view.esim_session.config.mode != MEP_B:
                isdr = view.esim_session.view(ISDR_PORT)
                isdr.connect()
                read_port_list(isdr)
        except Exception as error:  # noqa: BLE001 - the ports are listed without their profiles
            notes.append(f"[*] profile list not read: {error}")
        return notes + picker_lines(view.esim_session.status(), family=family)
    if verb != "PORT":
        return [f"[!] Usage: {PORT_VERB_USAGE}"]
    text = argument.strip()
    if text.upper() == "RESET":
        if view is None:
            return ["[!] PORT RESET: no card session; this card has a single interface (use RESET)."]
        try:
            atr = view.esim_port_reset()
        except EsimPortError as error:
            return [f"[!] PORT RESET: {error}"]
        return [f"[+] Port {view.esim_port}: LSE reset, ATR {bytes(atr or b'').hex().upper()}"]
    if len(text) == 0:
        return [f"[!] Usage: {PORT_VERB_USAGE}"]
    try:
        port = parse_esim_port("isdr" if text.lower() in ("i", "isdr") else text)
    except ValueError as error:
        return [f"[!] PORT: {error}"]
    if port == ISDR_PORT and family != FAMILY_ESIM:
        return ["[!] PORT: this shell runs on a profile's port, not on the ISD-R"]
    if switch_to is None:
        return ["[!] PORT: this shell cannot move between ports"]
    try:
        moved = switch_to(port)
    except (EsimPortError, ValueError, RuntimeError) as error:
        return [f"[!] PORT {text}: {error}"]
    set_env_esim_port(port)
    line = banner_line(moved)
    return [f"[+] {line}" if line else f"[+] Port {port}"]


def shell_port_verb(
    command: str,
    argument: str,
    *,
    family: str,
    connection: Any = None,
    reader_index: int = 0,
    reader_name: str = "",
    switch_to: Callable[[int | str], Any] | None = None,
    out: Callable[[str], None] = print,
) -> None:
    """PORTS / PORT for a shell that may hold no connection between commands.

    The connection is the shell's own when it is a port view, else a view of the card session
    open for its reader (the ISD-R for the eSIM Management shells, the shell's --esim-port for
    the others). For the eSIM Management shells PORT n moves the ISD-R (MEP-B only, SGP.22 v3.1
    §3.4.1); the profile shells pass their own *switch_to*.
    """
    from yggdrasim_common.card_backend import esim_session_for
    from yggdrasim_common.esim_ports import ISDR_PORT, IsdrView, port_view_of

    view = port_view_of(connection)
    if view is None:
        session = esim_session_for(reader_index=reader_index, reader_name=reader_name)
        if session is not None:
            wanted = env_esim_port()
            if family == FAMILY_ESIM or wanted is None:
                wanted = ISDR_PORT if family == FAMILY_ESIM else 0
            view = session.view(wanted)
            view.connect()
    if switch_to is None and family == FAMILY_ESIM:

        def switch_to(port: int | str) -> Any:
            if not isinstance(view, IsdrView) or not isinstance(port, int):
                raise ValueError("this shell runs on the ISD-R; start it with --esim-port isdr")
            view.move_to(port)
            return view

    for line in port_verb(command, argument, view if view is not None else connection, switch_to=switch_to, family=family):
        out(line)
    if family == FAMILY_ESIM and command.strip().upper() == "PORT" and isinstance(view, IsdrView):
        # The ISD-R stays the shell's target: the environment keeps 'isdr', not the port it moved to.
        set_env_esim_port(ISDR_PORT)


def iter_port_verbs() -> Iterable[str]:
    return tuple(PORT_VERB_HELP)
