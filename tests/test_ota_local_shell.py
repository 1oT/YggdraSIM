# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""Local OTA platform shell (``python -m SCP80.ota_local``): verbs, batch verdicts and keys kept off the line."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from ota_local_support import EID, ICCID, KEY_ENC, KEY_MAC, FakeOtaCard  # noqa: E402

from SCP80.ota_local.service import OtaPlatform  # noqa: E402
from SCP80.ota_local.shell import OtaLocalShell  # noqa: E402
from SCP80.ota_local.store import STATE_DONE, OtaStore  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def shell(tmp_path: Path, monkeypatch) -> OtaLocalShell:
    monkeypatch.setenv("YGGDRASIM_ALLOW_DEMO_KEYS", "1")
    (tmp_path / "kic").write_text(KEY_ENC.hex(), encoding="utf-8")
    (tmp_path / "kid").write_text(KEY_MAC.hex(), encoding="utf-8")
    platform = OtaPlatform(OtaStore(tmp_path / "ota.sqlite3"), counter_path=tmp_path / "c.json")
    shell = OtaLocalShell(platform)
    assert shell.run_commands(
        f"CARD ADD card eid={EID} iccid={ICCID} route=export; "
        f"KEYSET ADD card rfm scp80 domain=MNO-SD tar=B00120 kic=@{tmp_path / 'kic'} kid=@{tmp_path / 'kid'}"
    )
    return shell


def test_queue_export_and_por_through_the_shell(shell, capsys):
    assert shell.run_commands("QUEUE card rfm rfm compact 00A40004022FE2 00B000000A --note iccid")
    operation = shell.platform.store.operations()[0]
    assert shell.run_commands(f"EXPORT {operation.id}")
    exported = shell.platform.store.operation(operation.id)
    card = FakeOtaCard()
    card._answer(bytes.fromhex(exported.data["envelopes"][0]))
    fetched, _ = card._answer(bytes.fromhex("8012000000"))
    assert shell.run_commands(f"POR {operation.id} {fetched.hex()}; COUNTERS card; OPS card done")
    out = capsys.readouterr().out
    assert shell.platform.store.operation(operation.id).state == STATE_DONE
    assert "TAR B00120: next 0000000002, confirmed 0000000001" in out
    assert f"op {operation.id} card/rfm scp80 rfm compact: DONE" in out


def test_keys_are_not_shown(shell, capsys):
    assert shell.run_commands("CARD SHOW card")
    out = capsys.readouterr().out
    assert KEY_ENC.hex().upper() not in out.upper() and KEY_MAC.hex().upper() not in out.upper()
    assert '"kic": "(set)"' in out


def test_a_refused_command_fails_the_batch(shell):
    assert not shell.run_commands("QUEUE card rfm rfm compact 00B000000A 00A40004022FE2")  # case 2 not last
    assert not shell.run_commands("QUEUE card nothing rfm compact 00A40004022FE2")
    assert not shell.run_commands("CARD REMOVE card")  # without --yes
    assert shell.platform.store.card("card") is not None


def test_a_script_file(shell, tmp_path):
    script = tmp_path / "script.txt"
    script.write_text("# EF.ICCID\n00A40004022FE2\n@immediate 01\n00B000000A\n", encoding="utf-8")
    assert shell.run_commands(f"QUEUE card rfm rfm expanded --file {script}")
    operation = shell.platform.store.operations()[0]
    assert operation.data["secured"].startswith("AA")
    assert "8101" + "01" in operation.data["secured"]


def test_trigger_and_parameters(shell):
    assert shell.run_commands(
        "KEYSET ADD card isd scp80 domain=ISD tar=000000 kic=" + KEY_ENC.hex() + " kid=" + KEY_MAC.hex() + "; "
        "KEYSET ADD card tls scp81 domain=ISD psk_identity=PSKID1 psk=" + "11" * 16 + " retry_counter=2 retry_delay=60; "
        "TRIGGER card isd tls; "
        "PARAMS card isd tls host=192.0.2.10 port=8443 uri=/ota/admin http_host=ras.example.test"
    )
    trigger, params = shell.platform.store.operations()[-2:]
    assert trigger.kind == "trigger" and trigger.data["secured"].startswith("81")
    assert params.kind == "ram" and "80E29000" in params.data["secured"]
    assert "3E0521C000020A" in params.data["secured"]  # Other Address, IPv4 192.0.2.10 (clause 3.8.1)


def test_the_module_runs_a_batch_and_exits_one_on_a_failure(tmp_path):
    env = dict(os.environ, YGGDRASIM_RUNTIME_ROOT=str(tmp_path / "runtime"),
               YGGDRASIM_LOCAL_OTA_STORE=str(tmp_path / "store"), PYTHONPATH=str(ROOT),
               PCSCLITE_CSOCK_NAME="/nonexistent/pcscd.comm")
    ok = subprocess.run([sys.executable, "-m", "SCP80.ota_local", "--cmd", f"CARD ADD card eid={EID}; CARD LIST"],
                        cwd=ROOT, env=env, capture_output=True, text=True, timeout=60)
    assert ok.returncode == 0, ok.stdout + ok.stderr
    assert f"EID {EID}" in ok.stdout
    assert (tmp_path / "store" / "local_ota.sqlite3").is_file()
    failed = subprocess.run([sys.executable, "-m", "SCP80.ota_local", "--cmd", "OP 99"], cwd=ROOT, env=env,
                            capture_output=True, text=True, timeout=60)
    assert failed.returncode == 1


def test_no_surface_of_an_operation_shows_a_key(shell, capsys):
    assert shell.run_commands("QUEUE card rfm rfm expanded 00A40004022FE2 00B000000A")
    operation = shell.platform.store.operations()[0]
    assert shell.run_commands(f"PREVIEW {operation.id}; EXPORT {operation.id}; OP {operation.id}; OPS all --json; "
                              "KEYSET LIST card; CARD SHOW card")
    out = capsys.readouterr().out.upper()
    assert KEY_ENC.hex().upper() not in out and KEY_MAC.hex().upper() not in out
    assert KEY_ENC.hex().upper() not in json.dumps(shell.platform.store.operation(operation.id).data).upper()


def test_a_por_that_fails_fails_the_batch(shell):
    """A PoR whose checksum does not verify prints a '[-]' line, so ``--cmd`` exits 1."""
    assert shell.run_commands("QUEUE card rfm rfm compact 00A40004022FE2 00B000000A")
    operation = shell.platform.store.operations()[0]
    assert shell.run_commands(f"EXPORT {operation.id}")
    card = FakeOtaCard(tamper_por=True)
    card._answer(bytes.fromhex(shell.platform.store.operation(operation.id).data["envelopes"][0]))
    fetched, _ = card._answer(bytes.fromhex("8012000000"))
    assert not shell.run_commands(f"POR {operation.id} {fetched.hex()}")


def test_counters_set_after_a_low_counter(shell, capsys):
    assert shell.run_commands("COUNTERS SET card rfm 0000000010; COUNTERS card")
    assert "TAR B00120: next 0000000010" in capsys.readouterr().out
    assert not shell.run_commands("COUNTERS SET card rfm 10")
