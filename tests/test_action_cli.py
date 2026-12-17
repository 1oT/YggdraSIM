# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
"""The command-line runner for action specs (``yggdrasim_common.action_cli``).

It must hand the dispatcher what the GUI routes hand it: coerced inputs, a stop flag, and the
reader claimed for the length of the call. What it cannot reproduce it refuses.
"""

from __future__ import annotations

import pytest

from yggdrasim_common import action_cli, reader_claims
from yggdrasim_common.gui_server.actions.registry import ActionField, ActionSpec


def _spec(dispatcher, *, inputs=(), streams=False, output_kind="json", uses_reader=None, name="probe"):
    return ActionSpec(id=f"plugin.example.{name}", subsystem="Example", title=f"Probe {name}",
                      description="A probe action.", inputs=tuple(inputs), output_kind=output_kind,
                      dispatcher=dispatcher, streams=streams, uses_reader=uses_reader)


def _lines():
    seen: list[str] = []
    return seen, seen.append


def test_a_sync_action_gets_coerced_inputs_and_a_stop_flag() -> None:
    calls = []

    def dispatcher(ctx, *, count=None, flag=None, mode=None):
        calls.append((count, flag, mode, ctx.extras["cancel_event"].is_set()))
        return {"count": count}

    spec = _spec(dispatcher, inputs=(
        ActionField(name="count", label="Count", kind="int", required=True),
        ActionField(name="flag", label="Flag", kind="bool", required=False, default=False),
        ActionField(name="mode", label="Mode", kind="enum", required=False, default="a", choices=("a", "b")),
    ))
    seen, out = _lines()
    assert action_cli.run_line([spec], "probe count=0x10 --flag mode=b", out=out) == 0
    assert calls == [(16, True, "b", False)]
    assert '"count": 16' in "\n".join(seen)


def test_bad_input_is_refused_before_the_dispatcher() -> None:
    called = []
    spec = _spec(lambda ctx, **kw: called.append(kw), inputs=(
        ActionField(name="mode", label="Mode", kind="enum", required=True, choices=("a", "b")),))
    seen, out = _lines()
    assert action_cli.run_line([spec], "probe mode=c", out=out) == 1
    assert action_cli.run_line([spec], "probe other=1", out=out) == 1
    assert action_cli.run_line([spec], "probe mode", out=out) == 1
    assert action_cli.run_line([spec], "missing", out=out) == 1
    assert called == []


def test_internal_fields_and_card_sessions_are_refused() -> None:
    internal = _spec(lambda ctx, **kw: {}, inputs=(
        ActionField(name="blob", label="Blob", kind="internal", required=False),), name="internal")
    session = _spec(lambda ctx, **kw: {}, inputs=(
        ActionField(name="session_id", label="Session", kind="string", required=False),), name="session")
    seen, out = _lines()
    assert action_cli.run_line([internal], "internal blob=AA", out=out) == 1
    assert action_cli.run_line([session], "session", out=out) == 1
    assert "GUI card session" in seen[-1]


def test_a_stream_fails_on_an_error_event_or_a_failed_done() -> None:
    def make(events):
        async def dispatcher(ctx):
            for event in events:
                yield event
        return dispatcher

    seen, out = _lines()
    good = _spec(make([{"level": "info", "message": "a"}, {"level": "done", "message": "b", "ok": True}]),
                 streams=True)
    assert action_cli.run_line([good], "probe", out=out) == 0
    for events in ([{"level": "error", "message": "x"}, {"level": "done", "message": "y"}],
                   [{"level": "done", "message": "y", "ok": False}],
                   [{"level": "info", "message": "no done"}]):
        assert action_cli.run_line([_spec(make(events), streams=True)], "probe", out=out) == 1
    assert "[-] y" in seen


def test_the_reader_is_claimed_for_the_call_and_a_held_reader_refuses_it() -> None:
    held_during = []

    async def dispatcher(ctx, *, reader=None):
        key = reader_claims.reader_key(reader)
        with pytest.raises(reader_claims.ReaderBusyError):
            reader_claims.claim(key, "other", wait_s=0.05)
        held_during.append(key)
        yield {"level": "done", "message": "ok", "ok": True}

    spec = _spec(dispatcher, streams=True, inputs=(
        ActionField(name="reader", label="Reader", kind="reader", required=False, default=""),))
    seen, out = _lines()
    assert action_cli.run_line([spec], "probe 'reader=Example Reader 00'", out=out) == 0
    assert len(held_during) == 1
    key = held_during[0]
    token = reader_claims.claim(key, "a GUI stream", long_running=True)
    try:
        assert action_cli.run_line([spec], "probe 'reader=Example Reader 00'", out=out) == 1
        assert "reader busy" in seen[-1]
    finally:
        reader_claims.release(key, token)
    assert len(held_during) == 1


def test_uses_reader_false_claims_nothing() -> None:
    def dispatcher(ctx, *, reader=None, eid=None):
        return {"ok": True}

    spec = _spec(dispatcher, uses_reader=lambda coerced: not coerced.get("eid"), inputs=(
        ActionField(name="reader", label="Reader", kind="reader", required=False, default=""),
        ActionField(name="eid", label="EID", kind="string", required=False, default="")))
    key = reader_claims.reader_key("Example Reader 00")
    token = reader_claims.claim(key, "a GUI stream", long_running=True)
    try:
        seen, out = _lines()
        assert action_cli.run_line([spec], "probe 'reader=Example Reader 00' eid=89049032000000000000000000000001",
                                   out=out) == 0
    finally:
        reader_claims.release(key, token)


def test_list_and_help_name_the_actions_and_their_fields() -> None:
    spec = _spec(lambda ctx, **kw: {}, inputs=(
        ActionField(name="path", label="Path", kind="path", required=True),
        ActionField(name="blob", label="Blob", kind="internal", required=False)))
    seen, out = _lines()
    assert action_cli.run_line([spec], "LIST", out=out) == 0
    assert any(line.strip().startswith("probe") for line in seen)
    seen.clear()
    assert action_cli.run_line([spec], "HELP probe", out=out) == 0
    text = "\n".join(seen)
    assert "path=<path>" in text and "blob" not in text
