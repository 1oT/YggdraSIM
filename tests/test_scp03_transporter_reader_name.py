# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
"""CardTransporter given a local PC/SC reader by its exact name and no index.

The name was honoured only for a registered remote reader: a local name
without its index opened index 0, whatever reader sat there. The transporter
now resolves the name as the shells' --reader does (resolve_reader_name) and
refuses a name no reader has, never falling back to index 0.
"""

from __future__ import annotations

from typing import Any

import pytest

READERS = ["Reader Zero 00 00", "Virtual PCD 00 00", "Virtual PCD 00 01"]


@pytest.fixture()
def card(monkeypatch: pytest.MonkeyPatch):
    import smartcard.System

    from SCP03.transport import card as card_module

    monkeypatch.setattr(smartcard.System, "readers", lambda: list(READERS))
    monkeypatch.setattr(card_module, "is_simulated_card_backend", lambda: False)
    return card_module


def _record(monkeypatch: pytest.MonkeyPatch, card_module) -> list[dict[str, Any]]:
    seen: list[dict[str, Any]] = []
    monkeypatch.setattr(card_module, "create_card_connection", lambda **kw: seen.append(kw) or object())
    return seen


def test_a_local_name_without_its_index_opens_that_reader(card, monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _record(monkeypatch, card)

    transporter = card.CardTransporter(reader_name="Virtual PCD 00 01")

    assert seen == [{"reader_index": 2, "reader_name": "Virtual PCD 00 01"}]
    assert transporter.reader_index == 2


def test_a_name_wins_over_a_stale_index(card, monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _record(monkeypatch, card)

    card.CardTransporter(reader_index=0, reader_name="Virtual PCD 00 00")

    assert seen[-1]["reader_index"] == 1


def test_an_unknown_name_is_refused_and_nothing_is_opened(card, monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _record(monkeypatch, card)

    with pytest.raises(RuntimeError):
        card.CardTransporter(reader_name="Virtual PCD 00 09")

    assert seen == []


def test_a_reconnect_resolves_the_name_again(card, monkeypatch: pytest.MonkeyPatch) -> None:
    import smartcard.System

    seen = _record(monkeypatch, card)
    transporter = card.CardTransporter(reader_name="Virtual PCD 00 00")
    # The physical reader parked: the virtual one moves to index 0.
    monkeypatch.setattr(smartcard.System, "readers", lambda: list(READERS[1:]))

    assert transporter.connect() is True
    assert seen[-1]["reader_index"] == 0
