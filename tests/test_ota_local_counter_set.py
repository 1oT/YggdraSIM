# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""Local OTA platform: the counter correction on both surfaces.

A PoR of '02' (CNTR low, TS 102 225 v19 clause 5.2 Table 5), or an unsecured
'06' with CNTR zero, calls for the operator to set the key set's next
counter. The shell had COUNTERS SET; the GUI showed the counters and the
hint but could not set one. Both now go through ``OtaPlatform.set_next_counter``,
and a PoR that verifies confirms the counter set.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from ota_local_support import EID, ICCID, KEY_ENC, KEY_MAC, FakeOtaCard  # noqa: E402

from SCP80.ota_local import por as por_module  # noqa: E402
from SCP80.ota_local.service import OtaPlatform, PlatformError  # noqa: E402
from SCP80.ota_local.shell import OtaLocalShell  # noqa: E402
from SCP80.ota_local.store import STATE_DONE, STATE_ERROR, OtaStore  # noqa: E402
from yggdrasim_common.gui_server.actions.registry import ActionContext, ensure_builtin_actions_loaded  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
READ_ICCID = "00A40004022FE2\n00B000000A"
TAR = bytes.fromhex("B00120")


@pytest.fixture
def store(tmp_path: Path, monkeypatch) -> Path:
    monkeypatch.setenv("YGGDRASIM_RUNTIME_ROOT", str(tmp_path / "runtime"))
    monkeypatch.setenv("YGGDRASIM_LOCAL_OTA_STORE", str(tmp_path / "store"))
    monkeypatch.setenv("YGGDRASIM_ALLOW_DEMO_KEYS", "1")
    return tmp_path / "store"


def _actions() -> dict:
    registry = ensure_builtin_actions_loaded()
    return {spec.id: spec for spec in registry.all() if spec.subsystem == "Local OTA"}


def _add_card(actions: dict, ctx: ActionContext) -> None:
    actions["ota_local.card_add"].dispatcher(ctx, name="card", eid=EID, iccid=ICCID, route="export")
    actions["ota_local.keyset_scp80"].dispatcher(ctx, card="card", name="rfm", domain="MNO-SD", tar="B00120",
                                                 kic=KEY_ENC.hex(), kid=KEY_MAC.hex(), kic_indicator="12",
                                                 kid_indicator="12", spi="1639")


def _send(card: FakeOtaCard):
    platform = OtaPlatform(OtaStore.default())
    operation = platform.queue("card", "rfm", kind="rfm", fmt="compact", script_text=READ_ICCID)
    return platform.send(operation.id, connection=card)


def test_the_gui_sets_the_next_counter_after_the_unsecured_06(store):
    actions = _actions()
    ctx = ActionContext()
    _add_card(actions, ctx)
    card = FakeOtaCard(low_counter_unsecured_06=True)
    assert _send(card).operation.state == STATE_DONE
    # Another sender moved the card's counter on; the platform's is low now.
    card.counters[TAR] = 0x18
    outcome = _send(card)
    assert outcome.operation.state == STATE_ERROR
    assert outcome.operation.data["por"]["status_code"] == "06"
    text = "\n".join(outcome.lines)
    assert "COUNTERS SET card rfm" in text and "in the GUI: Counters -- set" in text
    answer = actions["ota_local.cntr_set"].dispatcher(ctx, card="card", keyset="rfm", counter="0000000019")
    assert answer["set"] == {"card": "card", "keyset": "rfm", "tar": "B00120", "cntr": "0000000019"}
    assert [row["cntr"] for row in answer["counters"]] == ["0000000019"]
    outcome = _send(card)
    assert outcome.operation.state == STATE_DONE, outcome.lines
    assert outcome.operation.data["por"]["security"] == por_module.VERIFIED
    rows = actions["ota_local.cntr"].dispatcher(ctx, card="card")["counters"]
    assert rows[0]["card_cntr"] == "0000000019"


@pytest.mark.parametrize("value", ["19", "00000000ZZ", "000000000019", ""])
def test_the_gui_refuses_a_counter_that_is_not_five_octets(store, value):
    actions = _actions()
    ctx = ActionContext()
    _add_card(actions, ctx)
    with pytest.raises(PlatformError, match="10 hexadecimal digits"):
        actions["ota_local.cntr_set"].dispatcher(ctx, card="card", keyset="rfm", counter=value)
    assert actions["ota_local.cntr"].dispatcher(ctx, card="card")["counters"] == []


def test_the_shell_and_the_gui_set_the_same_entry(store):
    actions = _actions()
    ctx = ActionContext()
    _add_card(actions, ctx)
    shell = OtaLocalShell(platform=OtaPlatform(OtaStore.default()))
    assert shell.run_commands("COUNTERS SET card rfm 0000000010")
    assert actions["ota_local.cntr"].dispatcher(ctx, card="card")["counters"][0]["cntr"] == "0000000010"
    actions["ota_local.cntr_set"].dispatcher(ctx, card="card", keyset="rfm", counter="00000000a0")
    assert OtaPlatform(OtaStore.default()).counter_entries("card")[0]["cntr"] == "00000000A0"
    assert not shell.run_commands("COUNTERS SET card rfm 10")


def test_the_action_sits_in_the_queue_tab():
    action = _actions()["ota_local.cntr_set"]
    assert {field.name for field in action.inputs} == {"card", "keyset", "counter"}
    assert all(field.required for field in action.inputs)
    source = (ROOT / "gui_frontend" / "src" / "js" / "command-center.js").read_text(encoding="utf-8")
    block = source[source.index('id: "ota-local-queue"'):]
    block = block[:block.index("],")]
    assert "cntr_set" in re.findall(r'"([a-z0-9_]+)"', block)
