# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""YGGDRASIM_READER, set by the GUI terminal, picks the PC/SC reader of a shell.

It applies only where the caller chose nothing (no name, index 0), and a missing
reader fails instead of taking another card.
"""

from __future__ import annotations

import pytest

from yggdrasim_common import card_backend


class _Connection:
    def __init__(self, reader: "_Reader") -> None:
        self.reader = reader

    def connect(self, *args, **kwargs) -> None:
        return None


class _Reader:
    def __init__(self, name: str) -> None:
        self.name = name

    def __str__(self) -> str:
        return self.name

    def createConnection(self) -> _Connection:  # noqa: N802 - pyscard's name
        return _Connection(self)


READERS = [_Reader("Virtual PCD 00 00"), _Reader("Test Reader A 00 00"), _Reader("Test Reader B 01 00")]


@pytest.fixture
def chosen(monkeypatch: pytest.MonkeyPatch) -> list:
    picked: list = []
    monkeypatch.setenv(card_backend.CARD_BACKEND_ENV, "reader")
    monkeypatch.delenv(card_backend.CARD_RELAY_URL_ENV, raising=False)
    monkeypatch.setattr(card_backend, "_resolve_card_relay_url", lambda: ("", ""))
    monkeypatch.setattr(card_backend, "active_plugin_card_backend", lambda: None)
    monkeypatch.setattr(
        "yggdrasim_common.apdu_recorder.wrap_connection",
        lambda connection, source="": picked.append(connection.reader.name) or connection,
    )
    return picked


def test_the_pinned_reader_is_taken_by_name(monkeypatch, chosen) -> None:
    monkeypatch.setenv(card_backend.PINNED_READER_ENV, "Test Reader B 01 00")
    card_backend.create_card_connection(readers_func=lambda: READERS)
    assert chosen == ["Test Reader B 01 00"]


def test_a_reader_the_caller_chose_wins(monkeypatch, chosen) -> None:
    monkeypatch.setenv(card_backend.PINNED_READER_ENV, "Test Reader B 01 00")
    card_backend.create_card_connection(reader_index=1, readers_func=lambda: READERS)
    assert chosen == ["Test Reader A 00 00"]


def test_a_missing_pinned_reader_fails(monkeypatch, chosen) -> None:
    monkeypatch.setenv(card_backend.PINNED_READER_ENV, "Test Reader C 02 00")
    with pytest.raises(RuntimeError, match="is not attached"):
        card_backend.create_card_connection(readers_func=lambda: READERS)
    assert chosen == []


def test_without_it_index_0_is_taken(monkeypatch, chosen) -> None:
    monkeypatch.delenv(card_backend.PINNED_READER_ENV, raising=False)
    card_backend.create_card_connection(readers_func=lambda: READERS)
    assert chosen == ["Virtual PCD 00 00"]
