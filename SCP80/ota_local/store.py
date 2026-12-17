# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""SQLite store of the Local OTA platform: cards, key sets, operations and SCP81 sessions.

One file, ``local_ota.sqlite3`` in the store directory, shared by the shell,
the GUI server and the Remote Administration Server; every call opens its own
connection, so threads and processes can use it side by side. The counters of
SCP80 are not kept here: they live in the OTA shell's counter file
(``SCP80/counters.py``), so the shell and the platform never disagree on a
card's counter. Finished operations are pruned past the history cap, and
SCP81 sessions past their own cap.
"""

from __future__ import annotations

import datetime
import json
import os
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

STORE_DIR_ENV = "YGGDRASIM_LOCAL_OTA_STORE"
DATABASE_FILE = "local_ota.sqlite3"
DEFAULT_HISTORY_CAP = 10000
SESSION_CAP = 2000
OPERATION_HISTORY_CAP = 32

STATE_CREATED = "CREATED"
STATE_SENT = "SENT"
STATE_DONE = "DONE"
STATE_ERROR = "ERROR"
STATE_CANCELED = "CANCELED"
FINAL_STATES = (STATE_DONE, STATE_ERROR, STATE_CANCELED)
PENDING_STATES = (STATE_CREATED, STATE_SENT)

PROTOCOL_SCP80 = "scp80"
PROTOCOL_SCP81 = "scp81"
PROTOCOLS = (PROTOCOL_SCP80, PROTOCOL_SCP81)

ROUTE_READER = "reader"
ROUTE_EXPORT = "export"
# A card in a modem behind a live HIL bridge: SEND puts the ENVELOPEs on it
# through the bridge's POST /envelope (Tools/HilBridge/envelope_inject).
ROUTE_BRIDGE = "bridge"
ROUTES = (ROUTE_READER, ROUTE_EXPORT, ROUTE_BRIDGE)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS card (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    eid TEXT NOT NULL DEFAULT '',
    iccid TEXT NOT NULL DEFAULT '',
    route TEXT NOT NULL DEFAULT 'reader',
    reader TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    data TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS keyset (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    card_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    protocol TEXT NOT NULL,
    domain TEXT NOT NULL DEFAULT '',
    data TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    UNIQUE (card_id, name)
);
CREATE TABLE IF NOT EXISTS operation (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    card_id INTEGER NOT NULL,
    keyset_id INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    kind TEXT NOT NULL,
    format TEXT NOT NULL,
    state TEXT NOT NULL,
    position INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    data TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS operation_card ON operation (card_id, state, position);
CREATE TABLE IF NOT EXISTS session (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    card_id INTEGER,
    keyset_id INTEGER,
    identity TEXT NOT NULL DEFAULT '',
    started_at TEXT NOT NULL,
    ended_at TEXT,
    ending TEXT NOT NULL DEFAULT '',
    data TEXT NOT NULL DEFAULT '{}'
);
"""


def utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()


def store_directory() -> Path:
    """The store directory: the env override, else ``~/.yggdrasim/local_ota``."""
    override = os.environ.get(STORE_DIR_ENV, "").strip()
    if len(override) > 0:
        return Path(os.path.expanduser(override))
    return Path(os.path.expanduser("~")) / ".yggdrasim" / "local_ota"


class StoreError(RuntimeError):
    """A request names a card, key set or operation that is not there, or one in the wrong state."""


@dataclass
class Card:
    id: int
    name: str
    eid: str = ""
    iccid: str = ""
    route: str = ROUTE_READER
    reader: str = ""
    created_at: str = ""
    data: dict[str, Any] = field(default_factory=dict)


@dataclass
class KeySet:
    """One key set of a card: SCP80 (TS 102 225) or SCP81 (GP Amendment B v1.2)."""

    id: int
    card_id: int
    name: str
    protocol: str
    domain: str = ""
    data: dict[str, Any] = field(default_factory=dict)
    created_at: str = ""

    def get(self, key: str, default: str = "") -> str:
        return str(self.data.get(key, default) or default)


@dataclass
class Operation:
    id: int
    card_id: int
    keyset_id: int
    protocol: str
    kind: str
    format: str
    state: str
    position: int
    created_at: str = ""
    updated_at: str = ""
    data: dict[str, Any] = field(default_factory=dict)

    @property
    def final(self) -> bool:
        return self.state in FINAL_STATES


@dataclass
class Session:
    id: int
    card_id: int | None
    keyset_id: int | None
    identity: str
    started_at: str
    ended_at: str | None = None
    ending: str = ""
    data: dict[str, Any] = field(default_factory=dict)


def _loads(text: str) -> dict[str, Any]:
    try:
        value = json.loads(text or "{}")
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


class OtaStore:
    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        # Key sets are kept in clear: the directory is the operator's alone (0700), the database 0600.
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not self.path.exists():
            self.path.touch(mode=0o600)
        with self._connect() as connection:
            connection.executescript(_SCHEMA)

    @classmethod
    def default(cls) -> "OtaStore":
        return cls(store_directory() / DATABASE_FILE)

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(str(self.path), timeout=15.0, isolation_level=None)
        connection.row_factory = sqlite3.Row
        try:
            connection.execute("PRAGMA journal_mode=WAL")
            yield connection
        finally:
            connection.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """One write transaction; BEGIN IMMEDIATE serialises writers across processes."""
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                yield connection
            except BaseException:
                connection.execute("ROLLBACK")
                raise
            connection.execute("COMMIT")

    # -- cards ---------------------------------------------------------------

    @staticmethod
    def _card(row: sqlite3.Row) -> Card:
        return Card(
            id=row["id"], name=row["name"], eid=row["eid"], iccid=row["iccid"], route=row["route"],
            reader=row["reader"], created_at=row["created_at"], data=_loads(row["data"]),
        )

    def add_card(self, name: str, *, eid: str = "", iccid: str = "", route: str = ROUTE_READER,
                 reader: str = "") -> Card:
        if route not in ROUTES:
            raise StoreError(f"unknown route {route!r}; one of {', '.join(ROUTES)}.")
        with self.transaction() as connection:
            if connection.execute("SELECT 1 FROM card WHERE name = ?", (name,)).fetchone():
                raise StoreError(f"a card named {name!r} is already there.")
            cursor = connection.execute(
                "INSERT INTO card (name, eid, iccid, route, reader, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (name, eid, iccid, route, reader, utc_now()),
            )
            card_id = int(cursor.lastrowid)
        return self.card(card_id)

    def card(self, ref: int | str) -> Card:
        """A card by its number or its name."""
        with self._connect() as connection:
            row = None
            if isinstance(ref, int) or str(ref).isdigit():
                row = connection.execute("SELECT * FROM card WHERE id = ?", (int(ref),)).fetchone()
            if row is None:
                row = connection.execute("SELECT * FROM card WHERE name = ?", (str(ref),)).fetchone()
        if row is None:
            raise StoreError(f"no card {ref!r}.")
        return self._card(row)

    def cards(self) -> list[Card]:
        with self._connect() as connection:
            rows = connection.execute("SELECT * FROM card ORDER BY id").fetchall()
        return [self._card(row) for row in rows]

    def update_card(self, card: Card) -> None:
        if card.route not in ROUTES:
            raise StoreError(f"unknown route {card.route!r}; one of {', '.join(ROUTES)}.")
        with self.transaction() as connection:
            connection.execute(
                "UPDATE card SET name = ?, eid = ?, iccid = ?, route = ?, reader = ?, data = ? WHERE id = ?",
                (card.name, card.eid, card.iccid, card.route, card.reader, json.dumps(card.data), card.id),
            )

    def remove_card(self, card_id: int) -> None:
        with self.transaction() as connection:
            connection.execute("DELETE FROM operation WHERE card_id = ?", (card_id,))
            connection.execute("DELETE FROM keyset WHERE card_id = ?", (card_id,))
            connection.execute("DELETE FROM card WHERE id = ?", (card_id,))

    # -- key sets ------------------------------------------------------------

    @staticmethod
    def _keyset(row: sqlite3.Row) -> KeySet:
        return KeySet(
            id=row["id"], card_id=row["card_id"], name=row["name"], protocol=row["protocol"],
            domain=row["domain"], data=_loads(row["data"]), created_at=row["created_at"],
        )

    def put_keyset(self, card_id: int, name: str, protocol: str, domain: str, data: dict[str, Any]) -> KeySet:
        """Create the key set, or replace the one of that name on the card."""
        if protocol not in PROTOCOLS:
            raise StoreError(f"unknown protocol {protocol!r}; one of {', '.join(PROTOCOLS)}.")
        with self.transaction() as connection:
            row = connection.execute(
                "SELECT id FROM keyset WHERE card_id = ? AND name = ?", (card_id, name)
            ).fetchone()
            if row is None:
                connection.execute(
                    "INSERT INTO keyset (card_id, name, protocol, domain, data, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                    (card_id, name, protocol, domain, json.dumps(data), utc_now()),
                )
            else:
                connection.execute(
                    "UPDATE keyset SET protocol = ?, domain = ?, data = ? WHERE id = ?",
                    (protocol, domain, json.dumps(data), row["id"]),
                )
        return self.keyset(card_id, name)

    def keyset(self, card_id: int, ref: int | str) -> KeySet:
        with self._connect() as connection:
            row = None
            if isinstance(ref, int) or str(ref).isdigit():
                row = connection.execute(
                    "SELECT * FROM keyset WHERE card_id = ? AND id = ?", (card_id, int(ref))
                ).fetchone()
            if row is None:
                row = connection.execute(
                    "SELECT * FROM keyset WHERE card_id = ? AND name = ?", (card_id, str(ref))
                ).fetchone()
        if row is None:
            raise StoreError(f"no key set {ref!r} on card {card_id}.")
        return self._keyset(row)

    def keyset_by_id(self, keyset_id: int) -> KeySet:
        with self._connect() as connection:
            row = connection.execute("SELECT * FROM keyset WHERE id = ?", (keyset_id,)).fetchone()
        if row is None:
            raise StoreError(f"no key set {keyset_id}.")
        return self._keyset(row)

    def keysets(self, card_id: int | None = None) -> list[KeySet]:
        with self._connect() as connection:
            if card_id is None:
                rows = connection.execute("SELECT * FROM keyset ORDER BY card_id, id").fetchall()
            else:
                rows = connection.execute("SELECT * FROM keyset WHERE card_id = ? ORDER BY id", (card_id,)).fetchall()
        return [self._keyset(row) for row in rows]

    def remove_keyset(self, keyset: KeySet) -> None:
        with self.transaction() as connection:
            pending = connection.execute(
                "SELECT COUNT(*) FROM operation WHERE keyset_id = ? AND state IN (?, ?)",
                (keyset.id, *PENDING_STATES),
            ).fetchone()[0]
            if pending:
                raise StoreError(f"key set {keyset.name!r} has {pending} pending operation(s); cancel them first.")
            connection.execute("DELETE FROM keyset WHERE id = ?", (keyset.id,))

    # -- operations ----------------------------------------------------------

    @staticmethod
    def _operation(row: sqlite3.Row) -> Operation:
        return Operation(
            id=row["id"], card_id=row["card_id"], keyset_id=row["keyset_id"], protocol=row["protocol"],
            kind=row["kind"], format=row["format"], state=row["state"], position=row["position"],
            created_at=row["created_at"], updated_at=row["updated_at"], data=_loads(row["data"]),
        )

    def insert_operation(self, operation: Operation) -> Operation:
        now = utc_now()
        with self.transaction() as connection:
            position = connection.execute(
                "SELECT COALESCE(MAX(position), 0) + 1 FROM operation WHERE card_id = ?", (operation.card_id,)
            ).fetchone()[0]
            cursor = connection.execute(
                "INSERT INTO operation (card_id, keyset_id, protocol, kind, format, state, position, created_at,"
                " updated_at, data) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (operation.card_id, operation.keyset_id, operation.protocol, operation.kind, operation.format,
                 operation.state, position, now, now, json.dumps(operation.data)),
            )
            operation_id = int(cursor.lastrowid)
        self.prune()
        return self.operation(operation_id)

    def operation(self, operation_id: int) -> Operation:
        with self._connect() as connection:
            row = connection.execute("SELECT * FROM operation WHERE id = ?", (int(operation_id),)).fetchone()
        if row is None:
            raise StoreError(f"no operation {operation_id}.")
        return self._operation(row)

    def operations(self, card_id: int | None = None, *, states: tuple[str, ...] = (),
                   protocol: str = "", limit: int = 500) -> list[Operation]:
        clauses: list[str] = []
        values: list[Any] = []
        if card_id is not None:
            clauses.append("card_id = ?")
            values.append(card_id)
        if states:
            clauses.append(f"state IN ({', '.join('?' for _ in states)})")
            values.extend(states)
        if protocol:
            clauses.append("protocol = ?")
            values.append(protocol)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._connect() as connection:
            rows = connection.execute(
                f"SELECT * FROM operation {where} ORDER BY card_id, position LIMIT ?", (*values, int(limit))
            ).fetchall()
        return [self._operation(row) for row in rows]

    def save_operation(self, operation: Operation) -> None:
        history = operation.data.get("history")
        if isinstance(history, list) and len(history) > OPERATION_HISTORY_CAP:
            operation.data["history"] = history[-OPERATION_HISTORY_CAP:]
        with self.transaction() as connection:
            connection.execute(
                "UPDATE operation SET state = ?, position = ?, format = ?, updated_at = ?, data = ? WHERE id = ?",
                (operation.state, operation.position, operation.format, utc_now(), json.dumps(operation.data),
                 operation.id),
            )

    def prune(self, cap: int = DEFAULT_HISTORY_CAP) -> int:
        """Delete the oldest finished operations past *cap*; pending ones are never pruned."""
        with self.transaction() as connection:
            rows = connection.execute(
                f"SELECT id FROM operation WHERE state IN ({', '.join('?' for _ in FINAL_STATES)})"
                " ORDER BY id DESC LIMIT -1 OFFSET ?",
                (*FINAL_STATES, int(cap)),
            ).fetchall()
            for row in rows:
                connection.execute("DELETE FROM operation WHERE id = ?", (row["id"],))
        return len(rows)

    # -- SCP81 sessions ------------------------------------------------------

    @staticmethod
    def _session(row: sqlite3.Row) -> Session:
        return Session(
            id=row["id"], card_id=row["card_id"], keyset_id=row["keyset_id"], identity=row["identity"],
            started_at=row["started_at"], ended_at=row["ended_at"], ending=row["ending"], data=_loads(row["data"]),
        )

    def insert_session(self, card_id: int | None, keyset_id: int | None, identity: str,
                       data: dict[str, Any]) -> Session:
        with self.transaction() as connection:
            cursor = connection.execute(
                "INSERT INTO session (card_id, keyset_id, identity, started_at, data) VALUES (?, ?, ?, ?, ?)",
                (card_id, keyset_id, identity, utc_now(), json.dumps(data)),
            )
            session_id = int(cursor.lastrowid)
            connection.execute(
                "DELETE FROM session WHERE id IN (SELECT id FROM session ORDER BY id DESC LIMIT -1 OFFSET ?)",
                (SESSION_CAP,),
            )
        return self.session(session_id)

    def session(self, session_id: int) -> Session:
        with self._connect() as connection:
            row = connection.execute("SELECT * FROM session WHERE id = ?", (int(session_id),)).fetchone()
        if row is None:
            raise StoreError(f"no SCP81 session {session_id}.")
        return self._session(row)

    def sessions(self, card_id: int | None = None, limit: int = 50) -> list[Session]:
        with self._connect() as connection:
            if card_id is None:
                rows = connection.execute("SELECT * FROM session ORDER BY id DESC LIMIT ?", (int(limit),)).fetchall()
            else:
                rows = connection.execute(
                    "SELECT * FROM session WHERE card_id = ? ORDER BY id DESC LIMIT ?", (card_id, int(limit))
                ).fetchall()
        return [self._session(row) for row in rows]

    def save_session(self, session: Session) -> None:
        with self.transaction() as connection:
            connection.execute(
                "UPDATE session SET ended_at = ?, ending = ?, data = ? WHERE id = ?",
                (session.ended_at, session.ending, json.dumps(session.data), session.id),
            )
