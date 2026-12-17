# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
"""Command-line runner for Command Center action specs a plugin hands over.

A plugin whose service is a set of ``ActionSpec`` entries gets its command line
from here: ``run_cli(specs, argv)`` for ``python -m plugins.<name>`` and
``run_interactive(specs)`` for a launcher entry. It runs only the specs it is
given; it is no way to run an arbitrary registered action.

What the GUI routes do between a request and the dispatcher, and what this
runner does instead:

- inputs go through ``coerce_inputs``, as the routes do;
- the reader a reader field names is claimed through ``reader_claims`` for the
  length of the call (long-running for a streaming action, as the stream route
  claims it), which also takes the cross-process reader lock, so a run here
  and a GUI or console holder of the same reader take turns;
- the context carries the stop flag under ``cancel_event``; Ctrl-C sets it;
- not reproduced: card sessions (a spec with a ``session_id`` field is
  refused: a session lives in the GUI server), the live trace of the page, and
  ``internal`` fields, which only the page fills (a value for one is refused).
"""

from __future__ import annotations

import asyncio
import inspect
import json
import shlex
import threading
from typing import Any, Callable, Iterable, Optional, Sequence

from yggdrasim_common import reader_claims
from yggdrasim_common.gui_server.actions.registry import ActionContext, ActionSpec, coerce_inputs

# Event keys printed as the line itself; any other key of an event is printed as JSON below it.
_LINE_KEYS = frozenset({"level", "message", "phase", "ok", "spans", "cancelled"})
_INDICATOR = {"error": "[-]", "warn": "[!] Warning:", "warning": "[!] Warning:", "done": "[+]"}


class ActionCliError(ValueError):
    """A command line this runner cannot turn into a call."""


def action_name(spec: ActionSpec) -> str:
    """The name a spec is called by on the command line: its id's last segment."""
    return spec.id.rsplit(".", 1)[-1]


def find_spec(specs: Sequence[ActionSpec], name: str) -> ActionSpec:
    wanted = str(name or "").strip().lower().replace("-", "_")
    for spec in specs:
        if wanted in (spec.id.lower(), action_name(spec).lower()):
            return spec
    raise ActionCliError(f"no action {name!r}; known: {', '.join(action_name(spec) for spec in specs)}")


def parse_assignments(spec: ActionSpec, tokens: Iterable[str]) -> dict[str, str]:
    """``name=value`` tokens, and ``--name`` for a true bool, into the payload the routes receive."""
    fields = {field.name: field for field in spec.inputs}
    values: dict[str, str] = {}
    for token in tokens:
        if token.startswith("--") and "=" not in token:
            name = token[2:].replace("-", "_")
            if name not in fields or fields[name].kind != "bool":
                raise ActionCliError(f"{token}: only a bool field is given as a bare --flag")
            values[name] = "true"
            continue
        name, sep, value = token.partition("=")
        name = name.lstrip("-").replace("-", "_")
        if not sep:
            raise ActionCliError(f"{token!r}: write name=value")
        if name not in fields:
            raise ActionCliError(f"{action_name(spec)} has no field {name!r}")
        if fields[name].kind == "internal":
            raise ActionCliError(f"{name}: filled by the GUI page only")
        values[name] = value
    return values


def describe(spec: ActionSpec) -> list[str]:
    lines = [f"{action_name(spec)} -- {spec.title}", f"  {spec.description}"]
    for field in spec.inputs:
        if field.kind == "internal":
            continue
        shown = " ".join(repr(field.default).split())
        need = "required" if field.required else f"default {shown if len(shown) <= 60 else shown[:57] + '...'}"
        choices = f" one of {', '.join(field.choices)}" if field.choices else ""
        lines.append(f"  {field.name}=<{field.kind}>  ({need}){choices}  {field.label}")
    return lines


def _reader_to_claim(spec: ActionSpec, coerced: dict[str, Any]) -> Optional[str]:
    # The rule of routes/actions.py::_action_reader for a call without a card session.
    for field in spec.inputs:
        if field.kind == "reader":
            if spec.uses_reader is not None and not spec.uses_reader(coerced):
                return None
            return reader_claims.reader_key(coerced.get(field.name))
    return None


def _print_event(event: dict[str, Any], out: Callable[[str], None]) -> None:
    level = str(event.get("level") or "info").lower()
    message = str(event.get("message") or "")
    indicator = _INDICATOR.get(level, "[*]")
    if level == "done" and event.get("ok") is False:
        indicator = "[-]"
    if message:
        out(f"{indicator} {message}")
    extra = {key: value for key, value in event.items() if key not in _LINE_KEYS}
    if extra:
        out(json.dumps(extra, indent=2, default=str))


def _print_result(spec: ActionSpec, result: Any, out: Callable[[str], None]) -> bool:
    if isinstance(result, dict):
        text = result.get("markdown") or result.get("text")
        if spec.output_kind in ("markdown", "text") and isinstance(text, str):
            out(text)
        else:
            out(json.dumps(result, indent=2, default=str))
        return result.get("ok") is not False
    out(json.dumps(result, indent=2, default=str) if not isinstance(result, str) else result)
    return True


async def _drive(spec: ActionSpec, ctx: ActionContext, coerced: dict[str, Any], out: Callable[[str], None]) -> bool:
    dispatcher = spec.dispatcher
    if inspect.iscoroutinefunction(dispatcher) or inspect.isasyncgenfunction(dispatcher):
        produced = dispatcher(ctx, **coerced)
    else:
        # Off the event loop, as the run route calls a sync dispatcher.
        produced = await asyncio.to_thread(dispatcher, ctx, **coerced)
    if inspect.isasyncgen(produced):
        ok = True
        finished = False
        async for event in produced:
            if not isinstance(event, dict):
                out(str(event))
                continue
            _print_event(event, out)
            level = str(event.get("level") or "").lower()
            if level == "error":
                ok = False
            if level == "done":
                finished = True
                if event.get("ok") is False or event.get("cancelled"):
                    ok = False
        return ok and finished
    if inspect.isawaitable(produced):
        produced = await produced
    return _print_result(spec, produced, out)


def run_spec(spec: ActionSpec, values: dict[str, str], *, out: Callable[[str], None] = print) -> int:
    """Run one spec with command-line values; 0 when it succeeded, 1 otherwise."""
    if spec.dispatcher is None:
        out(f"[-] {action_name(spec)} is served by another endpoint of the GUI server.")
        return 1
    if any(field.name == "session_id" for field in spec.inputs):
        out(f"[-] {action_name(spec)} works on a GUI card session; run it from the GUI.")
        return 1
    try:
        coerced = coerce_inputs(spec, values)
    except ValueError as error:
        out(f"[-] {error}")
        return 1
    reader = _reader_to_claim(spec, coerced)
    cancel_event = threading.Event()
    ctx = ActionContext(extras={"cancel_event": cancel_event})
    token: object = None
    try:
        if reader is not None:
            token = reader_claims.claim(reader, f"{spec.title} on the command line", long_running=spec.streams)
        ok = asyncio.run(_drive(spec, ctx, coerced, out))
    except reader_claims.ReaderBusyError as busy:
        out(f"[-] {busy}")
        return 1
    except KeyboardInterrupt:
        cancel_event.set()
        out("[-] stopped.")
        return 130
    except (ValueError, KeyError, FileNotFoundError, RuntimeError) as error:
        out(f"[-] {type(error).__name__}: {error}")
        return 1
    finally:
        cancel_event.set()
        if token is not None:
            reader_claims.release(reader, token)
    return 0 if ok else 1


def run_line(specs: Sequence[ActionSpec], line: str, *, out: Callable[[str], None] = print) -> int:
    """``LIST``, ``HELP [action]`` or ``<action> name=value ...``."""
    try:
        tokens = shlex.split(line)
    except ValueError as error:
        out(f"[-] {error}")
        return 1
    if not tokens:
        return 0
    verb = tokens[0].upper()
    if verb in ("LIST", "HELP") and len(tokens) == 1:
        for spec in specs:
            out(f"  {action_name(spec):<34} {spec.title}")
        out("Run: <action> name=value ...   HELP <action> lists its fields.")
        return 0
    try:
        if verb == "HELP":
            for row in describe(find_spec(specs, tokens[1])):
                out(row)
            return 0
        spec = find_spec(specs, tokens[0])
        values = parse_assignments(spec, tokens[1:])
    except ActionCliError as error:
        out(f"[-] {error}")
        return 1
    return run_spec(spec, values, out=out)


def run_cli(specs: Sequence[ActionSpec], argv: Optional[Sequence[str]] = None, *, prog: str = "") -> int:
    """Entry point for ``python -m``: the arguments are one line; none lists the actions."""
    import sys

    args = list(sys.argv[1:] if argv is None else argv)
    if args in ([], ["-h"], ["--help"]):
        if prog:
            print(f"usage: {prog} <action> name=value ... | HELP <action> | LIST")
        return run_line(specs, "LIST")
    return run_line(specs, shlex.join(args))


def run_interactive(specs: Sequence[ActionSpec], *, title: str) -> None:
    """Launcher entry: one line per action until a blank line, EXIT or Q."""
    print(title)
    run_line(specs, "LIST")
    while True:
        try:
            line = input(f"[{title}] > ").strip()
        except EOFError:
            return
        if line.upper() in ("", "EXIT", "Q", "QUIT", "BACK"):
            return
        run_line(specs, line)


__all__ = [
    "ActionCliError",
    "action_name",
    "describe",
    "find_spec",
    "parse_assignments",
    "run_cli",
    "run_interactive",
    "run_line",
    "run_spec",
]
