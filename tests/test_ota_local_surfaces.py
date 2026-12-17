# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""Local OTA platform: the Command Center actions, the MCP shell gate and the env flag."""

from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path

import pytest

from yggdrasim_common.gui_server.actions.registry import ActionContext, ensure_builtin_actions_loaded

ROOT = Path(__file__).resolve().parents[1]
EID = "89049032123451234512345678901235"
ICCID = "89882012345678901230"


@pytest.fixture
def store(tmp_path: Path, monkeypatch) -> Path:
    monkeypatch.setenv("YGGDRASIM_RUNTIME_ROOT", str(tmp_path / "runtime"))
    monkeypatch.setenv("YGGDRASIM_LOCAL_OTA_STORE", str(tmp_path / "store"))
    monkeypatch.setenv("YGGDRASIM_ALLOW_DEMO_KEYS", "1")
    return tmp_path / "store"


def _actions() -> dict:
    registry = ensure_builtin_actions_loaded()
    return {spec.id: spec for spec in registry.all() if spec.subsystem == "Local OTA"}


def test_the_actions_are_registered_and_keys_are_secret_fields():
    actions = _actions()
    assert {"ota_local.cards", "ota_local.queue", "ota_local.send", "ota_local.por_import",
            "ota_local.server_start", "ota_local.sessions"} <= set(actions)
    secret = {field.name for spec in actions.values() for field in spec.inputs if field.secret}
    assert secret == {"kic", "kid", "psk"}
    assert actions["ota_local.send"].requires_card is True
    assert sum(spec.requires_card for spec in actions.values()) == 1


def test_an_action_round_trip_on_the_store_keeps_keys_out_of_its_answer(store):
    actions = _actions()
    ctx = ActionContext()
    actions["ota_local.card_add"].dispatcher(ctx, name="card", eid=EID, iccid=ICCID, route="export")
    answer = actions["ota_local.keyset_scp80"].dispatcher(ctx, card="card", name="rfm", tar="B00120",
                                                          kic="00" * 15 + "01", kid="00" * 15 + "02")
    assert answer["keyset"]["kic"] == "(set)" and answer["keyset"]["kid"] == "(set)"
    queued = actions["ota_local.queue"].dispatcher(ctx, card="card", keyset="rfm", kind="rfm", format="compact",
                                                   script="00A40004022FE2\n00B000000A")
    listed = actions["ota_local.cards"].dispatcher(ctx)
    text = json.dumps(listed) + json.dumps(queued)
    assert "000000000000000000000000000001" not in text
    assert listed["cards"][0]["pending"] == 1
    assert (store / "local_ota.sqlite3").stat().st_mode & 0o077 == 0


def test_every_action_sits_in_a_group_of_its_leaf():
    """The Command Center draws an action only through CC_ACTION_GROUPS_BY_SUBSYSTEM; an unlisted one falls to
    'Other'."""
    source = (ROOT / "gui_frontend" / "src" / "js" / "command-center.js").read_text(encoding="utf-8")
    assert re.search(r'id: "leaf-ota-local",\s*label: "Local OTA",\s*subsystem: "Local OTA"', source)
    block = source[source.index('    "Local OTA": ['):]
    block = block[:block.index("\n    ],\n")]
    suffixes = set(re.findall(r'"([a-z0-9_]+)"', block)) - {"ota-local-cards", "ota-local-queue", "ota-local-scp81"}
    assert {action.split(".", 1)[1] for action in _actions()} <= suffixes


def test_the_mcp_gate_classifies_every_verb_of_the_shell():
    spec = importlib.util.spec_from_file_location("ygg_mcp_server_ota", ROOT / "Tools" / "YggdraMCP" / "server.py")
    server = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(server)
    from SCP80.ota_local.shell import OtaLocalShell

    shell = server._SHELLS["ota_local"]
    assert shell.module == "SCP80.ota_local" and shell.card is False and "SEND" in shell.card_verbs
    classified = shell.read | shell.write | shell.destructive | shell.interactive
    from SCP80.ota_local import shell as shell_module

    registered = set(OtaLocalShell(platform=object())._handlers) | {"EXIT", "QUIT", "Q"}
    assert registered == set(shell_module._VERBS)
    assert registered - classified == {"KEYSET"}
    # KEYSET carries KIc, KID and PSK values, which an MCP tool argument would hand to the model provider.
    assert "KEYSET" in server._SECRET_ARGUMENT_VERBS
    assert server._classify_shell_verb("KEYSET ADD card k scp80 kic=00", "ota_local")["risk"] == "secret_argument"
    assert server._classify_shell_verb("OPS", "ota_local")["risk"] == "read"
    assert server._classify_shell_verb("CARD REMOVE card --yes", "ota_local")["risk"] == "destructive"


def test_the_store_flag_is_registered():
    from yggdrasim_common.env_flags import is_registered_flag

    assert is_registered_flag("YGGDRASIM_LOCAL_OTA_STORE")


def test_the_session_parameters_action_queues_store_data(store):
    actions = _actions()
    ctx = ActionContext()
    actions["ota_local.card_add"].dispatcher(ctx, name="card", eid=EID, iccid=ICCID, route="export")
    actions["ota_local.keyset_scp80"].dispatcher(ctx, card="card", name="isd", tar="000000", kic="11" * 16,
                                                 kid="22" * 16)
    actions["ota_local.keyset_scp81"].dispatcher(ctx, card="card", name="tls", psk_identity="PSKID1", psk="33" * 16,
                                                 poll_interval=3600)
    answer = actions["ota_local.params"].dispatcher(ctx, card="card", keyset="isd", tls_keyset="tls",
                                                    host="192.0.2.10", port=8443, retry_counter=2, retry_delay=60)
    # GP Amendment B v1.2 clause 3.8: STORE DATA, P1 '90' (BER-TLV, last block), tag '85'.
    assert answer["store_data"].startswith("80E29000") and "3E0521C000020A" in answer["store_data"]
    assert "8607" "0002" "2503001000" in answer["store_data"]
    assert actions["ota_local.sessions"].dispatcher(ctx, card="card")["polling"][0]["overdue"] is True
