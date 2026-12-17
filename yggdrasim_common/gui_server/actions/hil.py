# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""HIL bridge Command Center actions.

These actions surface and control the existing ``Tools.HilBridge``
supervisor / relay state from the GUI. Read-only actions inspect the
published runtime state, while the session actions mirror the wrapper
start / stop flow through the systemd user service.

Actions registered:

* ``hil.supervisor_status`` -- synchronous snapshot of
  ``runtime/state/hil_bridge_supervisor.json``. Returns the supervisor
  status, USB presence, bridge / REMSIM pids, and a compact summary the
  UI renders as key/value lines.
* ``hil.bridge_status`` -- synchronous HTTP probe of the live bridge
  relay status URL (from ``hil_bridge_card_relay.json``). Degrades
  gracefully when the relay is not yet up.
* ``hil.watch_supervisor`` -- streaming action: poll the supervisor
  state every N seconds and emit one ``{level, message, state}`` event
  per change. The UI renders this as a live status feed so operators
  can see the bridge come up / drop out without reloading the page.
* ``hil.list_readers`` -- enumerate the PC/SC readers the process can
  see right now. Useful for picking ``YGGDRASIM_HIL_READER_INDEX``.
* ``hil.service_status`` -- systemd user service state for the bridge.
* ``hil.service_control`` -- start / stop / restart / enable-now /
  disable the bridge user service. Destructive ones require the
  per-request ``confirm`` checkbox.
* ``hil.session_start`` / ``hil.session_stop`` -- start or stop the
  supervised HIL session using the same service-unit update flow as the
  terminal wrapper.
* ``hil.decode_snapshot`` -- read the active GSMTAP pcap with the same
  tshark-backed decoder used by the terminal decode view and return a
  bounded packet snapshot for the GUI HIL module.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import subprocess
import sys
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field as dataclass_field
from pathlib import Path
from typing import Any, AsyncIterator, Callable

from yggdrasim_common.frozen_dispatch import build_module_command

from .registry import ActionContext, ActionField, ActionSpec, get_registry


_LOGGER = logging.getLogger("yggdrasim.gui.actions.hil")

_DEFAULT_DECODE_LIMIT = 5000
_MAX_DECODE_LIMIT = 5000
_HIL_SESSION_MODE_RAW = "raw"
_HIL_SESSION_MODE_RAW_WIRESHARK = "raw_wireshark"
_HIL_SESSION_MODE_DECODED = "decoded"
_HIL_SESSION_MODES = (
    _HIL_SESSION_MODE_DECODED,
    _HIL_SESSION_MODE_RAW,
    _HIL_SESSION_MODE_RAW_WIRESHARK,
)


# ----------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------


def _load_supervisor_snapshot() -> dict[str, Any]:
    """Return the supervisor state JSON plus the file-level metadata.

    Separating the wrapper from the raw payload means the UI can render
    the path + mtime (so operators can see if the supervisor is updating
    its state file, without us having to parse every field).
    """
    from yggdrasim_common.hil_bridge_runtime import (
        read_supervisor_state,
        supervisor_state_path,
    )

    state_path = supervisor_state_path()
    state = read_supervisor_state() or {}
    exists = os.path.isfile(state_path)
    mtime = 0.0
    if exists:
        try:
            mtime = float(os.path.getmtime(state_path))
        except OSError:  # pragma: no cover -- stat races
            mtime = 0.0
    return {
        "state_path": state_path,
        "state_exists": exists,
        "state_mtime": mtime,
        "state": state,
    }


def _summary_lines_from_state(state: dict[str, Any]) -> list[dict[str, str]]:
    """Flatten the supervisor state dict into key/value rows."""
    lines: list[dict[str, str]] = []
    lines.append({"key": "Status", "value": str(state.get("status") or "(unknown)")})
    reason_text = str(state.get("reason") or "").strip()
    if len(reason_text) > 0:
        lines.append({"key": "Reason", "value": reason_text})
    lines.append({
        "key": "USB present",
        "value": "yes" if bool(state.get("usbPresent", False)) else "no",
    })
    usb_source = str(state.get("usbSource") or "").strip()
    if len(usb_source) > 0:
        lines.append({"key": "USB source", "value": usb_source})
    usb_error = str(state.get("usbError") or "").strip()
    if len(usb_error) > 0:
        lines.append({"key": "USB error", "value": usb_error})
    lines.append({
        "key": "Bridge running",
        "value": "yes" if bool(state.get("bridgeRunning", False)) else "no",
    })
    bridge_pid = int(state.get("bridgePid", 0) or 0)
    if bridge_pid > 0:
        lines.append({"key": "Bridge pid", "value": str(bridge_pid)})
    bridge_port = int(state.get("bridgePort", 0) or 0)
    if bridge_port > 0:
        lines.append({"key": "Bridge port", "value": str(bridge_port)})
    if bool(state.get("remsimClientEnabled", False)):
        lines.append({
            "key": "REMSIM client",
            "value": "running" if bool(state.get("remsimClientRunning", False)) else "stopped",
        })
        remsim_pid = int(state.get("remsimClientPid", 0) or 0)
        if remsim_pid > 0:
            lines.append({"key": "REMSIM pid", "value": str(remsim_pid)})
    reset_state = state.get("simtraceReset")
    if isinstance(reset_state, dict) and bool(reset_state.get("enabled", False)):
        reset_value = f"{str(reset_state.get('mode') or 'usb-reset')} ({int(reset_state.get('count', 0) or 0)}x)"
        last_reset = reset_state.get("last")
        if isinstance(last_reset, dict) and len(str(last_reset.get("error") or "").strip()) > 0:
            reset_value += f" -- last failed: {str(last_reset.get('error'))}"
        lines.append({"key": "SIMtrace2 pre-session reset", "value": reset_value})
    reader_index = int(state.get("readerIndex", -1) or -1)
    if reader_index >= 0:
        reader_label = str(state.get("readerName") or "").strip()
        suffix = ""
        if len(reader_label) > 0:
            suffix = f" ({reader_label})"
        lines.append({"key": "Reader index", "value": f"{reader_index}{suffix}"})
    return lines


def _diff_state(previous: dict[str, Any], current: dict[str, Any]) -> list[str]:
    """Return a human-readable list of fields that changed between two snapshots."""
    if len(previous) == 0:
        return ["initial snapshot"]
    tracked_keys = (
        "status",
        "reason",
        "usbPresent",
        "bridgeRunning",
        "bridgePid",
        "remsimClientRunning",
        "remsimClientPid",
    )
    changes: list[str] = []
    for key_name in tracked_keys:
        prev_value = previous.get(key_name)
        curr_value = current.get(key_name)
        if prev_value == curr_value:
            continue
        changes.append(f"{key_name}: {prev_value!r} → {curr_value!r}")
    return changes


# ----------------------------------------------------------------------
# Synchronous dispatchers
# ----------------------------------------------------------------------


def _dispatch_supervisor_status(ctx: ActionContext) -> dict[str, Any]:
    """Return a snapshot of the supervisor state JSON."""
    snapshot = _load_supervisor_snapshot()
    lines = _summary_lines_from_state(snapshot["state"]) if snapshot["state_exists"] else [
        {"key": "Status", "value": "(supervisor has not written state yet)"},
        {"key": "State file", "value": snapshot["state_path"]},
    ]
    return {
        "state_path": snapshot["state_path"],
        "state_exists": snapshot["state_exists"],
        "state_mtime": snapshot["state_mtime"],
        "lines": lines,
        "raw": snapshot["state"],
    }


def _dispatch_bridge_status(ctx: ActionContext) -> dict[str, Any]:
    """Return the live bridge relay status via HTTP, or a friendly error."""
    from yggdrasim_common.hil_bridge_runtime import read_bridge_status

    try:
        payload = read_bridge_status()
    except Exception as error:  # noqa: BLE001 -- relay not up is the common case
        return {
            "ok": False,
            "error": f"{type(error).__name__}: {error}",
            "raw": {},
        }
    return {
        "ok": True,
        "error": "",
        "raw": payload,
    }


# ----------------------------------------------------------------------
# Decoded capture snapshot
# ----------------------------------------------------------------------


def _default_decode_capture_path() -> str:
    from yggdrasim_common.runtime_paths import runtime_path

    capture_path = runtime_path("state", "hil_termshark", "live_capture.pcap")
    Path(capture_path).parent.mkdir(parents=True, exist_ok=True)
    return capture_path


def _extract_bridge_command_capture_path(command_value: Any) -> str:
    if isinstance(command_value, list) is False:
        return ""
    capture_flag = "--gsmtap-capture-path"
    for index, raw_value in enumerate(command_value):
        current_value = str(raw_value or "").strip()
        if current_value == capture_flag:
            if index + 1 >= len(command_value):
                return ""
            return str(command_value[index + 1] or "").strip()
        if current_value.startswith(f"{capture_flag}="):
            return current_value.split("=", 1)[1].strip()
    return ""


def _resolve_decode_capture_path(capture_path: Any = None) -> str:
    explicit_path = str(capture_path or "").strip()
    if len(explicit_path) > 0:
        return os.path.abspath(os.path.expanduser(explicit_path))
    try:
        snapshot = _load_supervisor_snapshot()
    except Exception:  # noqa: BLE001 - optional state file
        snapshot = {}
    state = snapshot.get("state", {}) if isinstance(snapshot, dict) else {}
    command_path = _extract_bridge_command_capture_path(state.get("bridgeCommand", []))
    if len(command_path) > 0:
        return os.path.abspath(os.path.expanduser(command_path))
    return _default_decode_capture_path()


def _remote_decode_capture_local_path() -> str:
    from yggdrasim_common.runtime_paths import runtime_path

    capture_path = runtime_path("state", "hil_termshark", "remote_live_capture.pcap")
    Path(capture_path).parent.mkdir(parents=True, exist_ok=True)
    return capture_path


def _remote_decode_capture_metadata_path(local_capture_path: str) -> Path:
    return Path(str(local_capture_path) + ".remote.json")


# Enough bytes to tell two captures apart at the same offset without
# pulling the whole file back over SSH on every poll.
_CAPTURE_BOUNDARY_PROBE_BYTES = 256


def _remote_capture_continues_local(
    *,
    ssh_target: Any,
    identity_file: Any,
    remote_expr: str,
    local_file: Path,
    boundary: int,
) -> bool:
    """Do the remote and local captures still agree at the append boundary?

    The writer truncates its capture in place, so a same-inode file of
    growing size is not proof that the local copy is a prefix of it. The
    bytes just before the boundary are compared instead; a mismatch means
    the remote file was rewritten and the mirror has to be refetched.
    """
    window = min(_CAPTURE_BOUNDARY_PROBE_BYTES, max(0, int(boundary)))
    if window <= 0:
        return False
    start = int(boundary) - window
    try:
        with local_file.open("rb") as handle:
            handle.seek(start)
            local_tail = handle.read(window)
    except OSError:
        return False
    if len(local_tail) != window:
        return False
    from yggdrasim_common.gui_server.actions import card_bridge as cb

    argv = cb._ssh_base_command(
        ssh_target=ssh_target,
        identity_file=identity_file,
        connect_timeout=5,
    )
    argv.append(f"tail -c +{start + 1} {remote_expr} | head -c {window}")
    try:
        probe = subprocess.run(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    if probe.returncode != 0:
        return False
    return bytes(probe.stdout or b"") == local_tail


def _load_remote_decode_capture_metadata(local_capture_path: str) -> dict[str, Any]:
    metadata_path = _remote_decode_capture_metadata_path(local_capture_path)
    if metadata_path.is_file() is False:
        return {}
    try:
        with metadata_path.open("r", encoding="utf-8") as handle:
            payload = json.load(handle)
    except (OSError, json.JSONDecodeError):
        return {}
    return payload if isinstance(payload, dict) else {}


def _write_remote_decode_capture_metadata(
    local_capture_path: str,
    *,
    remote_path: str,
    remote_size: int,
    remote_mtime: float,
    remote_inode: int = 0,
) -> None:
    metadata_path = _remote_decode_capture_metadata_path(local_capture_path)
    metadata_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "remote_path": str(remote_path or ""),
        "remote_size": int(remote_size),
        "remote_mtime": float(remote_mtime),
        "remote_inode": int(remote_inode or 0),
    }
    with metadata_path.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)
        handle.write("\n")


# The GUI polls the decode snapshot every 700 ms; one ssh round trip per
# poll is neither useful nor cheap, so the remote sync result is reused
# for this long before the remote file is stat'ed again.
_REMOTE_SYNC_MIN_INTERVAL_S = 3.0
_REMOTE_SYNC_LOCK = threading.Lock()
_REMOTE_SYNC_LAST: dict[str, Any] = {"at": 0.0, "result": None}


def _sync_remote_decode_capture_if_available() -> dict[str, Any]:
    """Rate-limited front for ``_sync_remote_decode_capture_uncached``."""
    now = time.monotonic()
    with _REMOTE_SYNC_LOCK:
        cached = _REMOTE_SYNC_LAST.get("result")
        if (
            cached is not None
            and (now - float(_REMOTE_SYNC_LAST.get("at") or 0.0)) < _REMOTE_SYNC_MIN_INTERVAL_S
        ):
            return dict(cached)
    result = _sync_remote_decode_capture_uncached()
    with _REMOTE_SYNC_LOCK:
        _REMOTE_SYNC_LAST["at"] = time.monotonic()
        _REMOTE_SYNC_LAST["result"] = dict(result)
    return result


def _sync_remote_decode_capture_uncached() -> dict[str, Any]:
    try:
        from yggdrasim_common.gui_server.actions import card_bridge as cb
    except Exception as error:  # noqa: BLE001
        return {
            "configured": False,
            "ok": False,
            "error": f"{type(error).__name__}: {error}",
        }

    state = cb._load_remote_rig_state()
    ssh_target = str(state.get("ssh_target") or "").strip()
    remote_path = str(state.get("remote_gsmtap_capture_path") or "").strip()
    if len(ssh_target) == 0 or len(remote_path) == 0:
        return {
            "configured": False,
            "ok": False,
            "error": "",
        }

    try:
        tunnel_pid = int(state.get("ssh_tunnel_pid", 0) or 0)
    except (TypeError, ValueError):
        tunnel_pid = 0
    if tunnel_pid <= 0 or cb._pid_is_running(tunnel_pid) is False:
        return {
            "configured": True,
            "ok": False,
            "capture_path": _remote_decode_capture_local_path(),
            "remote_capture_path": remote_path,
            "error": "remote HIL tunnel is not running",
        }

    identity_file = str(state.get("identity_file") or "").strip()
    local_path = _remote_decode_capture_local_path()
    remote_expr = cb._remote_shell_path_expr(remote_path)
    stat_command = (
        f"if [ ! -f {remote_expr} ]; then exit 3; fi; "
        f"printf '%s\\t%s\\t%s\\n' \"$(wc -c < {remote_expr})\" "
        f"\"$(stat -c %Y {remote_expr})\" \"$(stat -c %i {remote_expr} 2>/dev/null || echo 0)\""
    )
    stat_argv = cb._ssh_base_command(
        ssh_target=ssh_target,
        identity_file=identity_file,
        connect_timeout=5,
    )
    stat_argv.append(stat_command)
    try:
        stat_result = subprocess.run(
            stat_argv,
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as error:
        return {
            "configured": True,
            "ok": False,
            "capture_path": local_path,
            "remote_capture_path": remote_path,
            "error": f"{type(error).__name__}: {error}",
        }

    if stat_result.returncode != 0:
        return {
            "configured": True,
            "ok": False,
            "capture_path": local_path,
            "remote_capture_path": remote_path,
            "returncode": int(stat_result.returncode),
            "error": str(stat_result.stderr or "").strip() or "remote capture is not available yet",
        }

    fields = str(stat_result.stdout or "").strip().split()
    try:
        remote_size = int(fields[0])
        remote_mtime = float(fields[1])
    except (IndexError, TypeError, ValueError):
        return {
            "configured": True,
            "ok": False,
            "capture_path": local_path,
            "remote_capture_path": remote_path,
            "error": "remote capture stat output was not parseable",
        }
    remote_inode = 0
    try:
        remote_inode = int(fields[2]) if len(fields) > 2 else 0
    except (TypeError, ValueError):
        remote_inode = 0

    metadata = _load_remote_decode_capture_metadata(local_path)
    local_file = Path(local_path)
    if (
        local_file.is_file()
        and int(metadata.get("remote_size", -1) or -1) == remote_size
        and float(metadata.get("remote_mtime", -1.0) or -1.0) == remote_mtime
        and str(metadata.get("remote_path") or "") == remote_path
    ):
        return {
            "configured": True,
            "ok": True,
            "capture_path": local_path,
            "remote_capture_path": remote_path,
            "remote_capture_size": remote_size,
            "remote_capture_mtime": remote_mtime,
            "copied": False,
        }

    # A live GSMTAP pcap is append-only, so once the local copy holds the
    # first N bytes of the same remote file only the bytes past N are
    # fetched. Identity is not enough to prove that: the bridge's writer
    # truncates the capture in place on every restart, keeping the inode,
    # so a workbench closed across a restart and reopened after the file
    # regrew would append the new capture's tail onto the old one's copy
    # and produce a pcap whose second half starts mid-record. The bytes at
    # the boundary are compared before trusting the fast path.
    previous_size = int(metadata.get("remote_size", -1) or -1)
    previous_inode = int(metadata.get("remote_inode", 0) or 0)
    local_size = -1
    if local_file.is_file():
        try:
            local_size = int(local_file.stat().st_size)
        except OSError:
            local_size = -1
    append_only = (
        local_size > 0
        and local_size == previous_size
        and remote_size > previous_size
        and remote_inode > 0
        and previous_inode == remote_inode
        and str(metadata.get("remote_path") or "") == remote_path
        and _remote_capture_continues_local(
            ssh_target=ssh_target,
            identity_file=identity_file,
            remote_expr=remote_expr,
            local_file=local_file,
            boundary=previous_size,
        )
    )
    cat_argv = cb._ssh_base_command(
        ssh_target=ssh_target,
        identity_file=identity_file,
        connect_timeout=5,
    )
    if append_only:
        cat_argv.append(f"tail -c +{previous_size + 1} {remote_expr}")
    else:
        cat_argv.append(f"cat {remote_expr}")

    local_file.parent.mkdir(parents=True, exist_ok=True)
    target_path = local_file if append_only else Path(local_path + ".tmp")
    try:
        with target_path.open("ab" if append_only else "wb") as handle:
            cat_result = subprocess.run(
                cat_argv,
                stdout=handle,
                stderr=subprocess.PIPE,
                timeout=20,
                check=False,
            )
    except (OSError, subprocess.SubprocessError) as error:
        _discard_partial_remote_copy(target_path, append_only=append_only, keep_bytes=previous_size)
        return {
            "configured": True,
            "ok": False,
            "capture_path": local_path,
            "remote_capture_path": remote_path,
            "error": f"{type(error).__name__}: {error}",
        }
    if cat_result.returncode != 0:
        _discard_partial_remote_copy(target_path, append_only=append_only, keep_bytes=previous_size)
        stderr_text = bytes(cat_result.stderr or b"").decode("utf-8", errors="replace").strip()
        return {
            "configured": True,
            "ok": False,
            "capture_path": local_path,
            "remote_capture_path": remote_path,
            "returncode": int(cat_result.returncode),
            "error": stderr_text or "remote capture copy failed",
        }

    if not append_only:
        target_path.replace(local_file)
    _write_remote_decode_capture_metadata(
        local_path,
        remote_path=remote_path,
        remote_size=remote_size,
        remote_mtime=remote_mtime,
        remote_inode=remote_inode,
    )
    return {
        "configured": True,
        "ok": True,
        "capture_path": local_path,
        "remote_capture_path": remote_path,
        "remote_capture_size": remote_size,
        "remote_capture_mtime": remote_mtime,
        "copied": True,
        "appended": append_only,
    }


def _discard_partial_remote_copy(target_path: Path, *, append_only: bool, keep_bytes: int) -> None:
    """Undo a failed fetch: truncate an append back, or drop the temp file."""
    try:
        if append_only:
            if keep_bytes >= 0:
                os.truncate(target_path, keep_bytes)
        else:
            target_path.unlink(missing_ok=True)
    except OSError:
        pass


def _prepare_decode_capture(capture_path: Any = None) -> dict[str, Any]:
    explicit_path = str(capture_path or "").strip()
    if len(explicit_path) > 0:
        return {
            "capture_path": _resolve_decode_capture_path(explicit_path),
            "capture_source": "explicit",
            "remote_capture": {},
        }

    remote_capture = _sync_remote_decode_capture_if_available()
    if bool(remote_capture.get("ok")):
        return {
            "capture_path": str(remote_capture.get("capture_path") or ""),
            "capture_source": "remote",
            "remote_capture": remote_capture,
        }

    return {
        "capture_path": _resolve_decode_capture_path(None),
        "capture_source": "local",
        "remote_capture": remote_capture,
    }


def _normalize_session_mode(mode: Any) -> str:
    mode_text = str(mode or "").strip().lower().replace("-", "_")
    if mode_text in ("", "3", "decoded", "tshark", "termshark", "context", "dissector"):
        return _HIL_SESSION_MODE_DECODED
    if mode_text in ("1", "raw", "raw_only"):
        return _HIL_SESSION_MODE_RAW
    if mode_text in ("2", "wireshark", "raw_wireshark", "raw_plus_wireshark"):
        return _HIL_SESSION_MODE_RAW_WIRESHARK
    raise ValueError(
        "mode must be one of: " + ", ".join(_HIL_SESSION_MODES)
    )


def _truthy_switch(value: Any) -> bool:
    """An ActionField bool as the routes hand it over: True, "true", "1", "yes" or "on"."""
    if isinstance(value, bool):
        return value
    return str(value or "").strip().lower() in ("1", "true", "yes", "on")


def _bridge_command_uses_gsmtap(command_value: Any) -> bool | None:
    if isinstance(command_value, list) is False:
        return None
    for raw_value in command_value:
        if str(raw_value or "").strip() == "--no-gsmtap":
            return False
    return True


def _resolve_supervisor_quirks_env() -> tuple[str, str]:
    from yggdrasim_common.card_backend import get_sim_quirks_path

    allow_value = str(os.environ.get("YGGDRASIM_ALLOW_QUIRKS", "") or "").strip()
    quirks_path = get_sim_quirks_path()
    if len(allow_value) > 0:
        return quirks_path, allow_value
    if len(quirks_path) == 0:
        return "", ""
    return "none", ""


def _extract_bridge_command_option(command_parts: Any, option_name: str) -> str:
    normalized_option = str(option_name or "").strip()
    if len(normalized_option) == 0 or isinstance(command_parts, (list, tuple)) is False:
        return ""
    prefix = normalized_option + "="
    for index, raw_part in enumerate(command_parts):
        part_text = str(raw_part or "").strip()
        if part_text == normalized_option and index + 1 < len(command_parts):
            return str(command_parts[index + 1] or "").strip()
        if part_text.startswith(prefix):
            return part_text[len(prefix) :].strip()
    return ""


def _resolve_hil_remote_card_service_settings(supervisor_state: dict[str, Any]) -> tuple[str, str]:
    from yggdrasim_common.card_backend import (
        CARD_RELAY_TOKEN_FILE_ENV,
        CARD_RELAY_URL_ENV,
    )

    state = dict(supervisor_state or {})
    remote_card_url = str(os.environ.get(CARD_RELAY_URL_ENV, "") or "").strip()
    remote_card_token_file = str(os.environ.get(CARD_RELAY_TOKEN_FILE_ENV, "") or "").strip()
    bridge_command = state.get("bridgeCommand", [])
    if len(remote_card_url) == 0:
        remote_card_url = str(state.get("remoteCardUrl", "") or "").strip()
    if len(remote_card_url) == 0:
        remote_card_url = _extract_bridge_command_option(bridge_command, "--remote-card-url")
    if len(remote_card_token_file) == 0:
        remote_card_token_file = str(state.get("remoteCardTokenFile", "") or "").strip()
    if len(remote_card_token_file) == 0:
        remote_card_token_file = _extract_bridge_command_option(
            bridge_command,
            "--remote-card-token-file",
        )
    return remote_card_url, remote_card_token_file


def _build_hil_bridge_service_options(
    *,
    gsmtap_enabled: bool = True,
    gsmtap_capture_path: str = "",
    reader_index: Any = None,
    reader_name: Any = None,
    envelope_injection_enabled: bool = False,
) -> Any:
    from yggdrasim_common.card_backend import (
        CARD_BACKEND_ENV,
        SIM_EIM_IDENTITY_ENV,
        SIM_EUICC_STORE_ENV,
        SIM_ISDR_CONFIG_ENV,
        SIM_PROFILE_STORE_ENV,
        SIM_QUIRKS_ENV,
        get_card_backend,
        get_sim_eim_identity_path,
        get_sim_euicc_store_root,
        get_sim_isdr_config_path,
        get_sim_profile_store_path,
    )
    from yggdrasim_common.hil_bridge_runtime import (
        DEFAULT_USB_VIDPID,
        HilBridgeUserServiceOptions,
        REMSIM_ARGS_ENV,
        REMSIM_BINARY_ENV,
        extract_remsim_extra_args_from_supervisor_state,
        guess_bridge_python_executable,
        read_supervisor_state,
        resolve_apdu_timeout_service_setting,
        resolve_card_trace_enabled,
        resolve_modem_diag_device,
        resolve_simtrace_reset_service_settings,
        split_shell_like_arguments,
    )
    from yggdrasim_common.runtime_paths import bundle_path

    supervisor_state = read_supervisor_state()
    python_executable = guess_bridge_python_executable(
        supervisor_state,
        fallback=sys.executable,
    )
    reader_index_s = str(reader_index or "").strip()
    try:
        reader_index_i = (
            int(reader_index_s)
            if len(reader_index_s) > 0
            else int(supervisor_state.get("readerIndex", 0) or 0)
        )
    except (TypeError, ValueError):
        reader_index_i = 0
    reader_name_s = str(reader_name or "").strip()
    if len(reader_name_s) == 0:
        reader_name_s = str(supervisor_state.get("readerName", "") or "").strip()
    if len(reader_name_s) == 0:
        bridge_cfg = supervisor_state.get("bridgeConfig") or {}
        if isinstance(bridge_cfg, dict):
            reader_name_s = str(bridge_cfg.get("readerName", "") or "").strip()
    try:
        bridge_port = int(supervisor_state.get("bridgePort", 9997) or 9997)
    except (TypeError, ValueError):
        bridge_port = 9997
    quirks_env_value, allow_quirks_env_value = _resolve_supervisor_quirks_env()
    environment_overrides: list[tuple[str, str]] = [
        (CARD_BACKEND_ENV, get_card_backend()),
        (SIM_ISDR_CONFIG_ENV, get_sim_isdr_config_path()),
        (SIM_QUIRKS_ENV, quirks_env_value),
        (SIM_EIM_IDENTITY_ENV, get_sim_eim_identity_path()),
        (SIM_EUICC_STORE_ENV, get_sim_euicc_store_root()),
    ]
    if len(allow_quirks_env_value) > 0:
        environment_overrides.append(("YGGDRASIM_ALLOW_QUIRKS", allow_quirks_env_value))
    profile_store_path = get_sim_profile_store_path()
    if len(profile_store_path) > 0:
        environment_overrides.append((SIM_PROFILE_STORE_ENV, profile_store_path))
    remsim_args = extract_remsim_extra_args_from_supervisor_state(supervisor_state)
    remsim_args += split_shell_like_arguments(os.environ.get(REMSIM_ARGS_ENV, ""))
    remote_card_url, remote_card_token_file = _resolve_hil_remote_card_service_settings(
        supervisor_state
    )
    (
        simtrace_reset_mode,
        uhubctl_binary,
        uhubctl_location,
        uhubctl_port,
    ) = resolve_simtrace_reset_service_settings()

    return HilBridgeUserServiceOptions(
        python_executable=python_executable,
        working_directory=str(Path(__file__).resolve().parents[3]),
        reader_index=reader_index_i,
        reader_name=reader_name_s,
        host="127.0.0.1",
        port=bridge_port,
        advertise_host="127.0.0.1",
        usb_vidpid=DEFAULT_USB_VIDPID,
        gsmtap_enabled=bool(gsmtap_enabled),
        gsmtap_capture_path=str(gsmtap_capture_path or "").strip(),
        card_trace_enabled=resolve_card_trace_enabled(),
        remote_card_url=remote_card_url,
        remote_card_token_file=remote_card_token_file,
        remsim_binary=str(os.environ.get(REMSIM_BINARY_ENV, "") or "").strip(),
        remsim_args=remsim_args,
        simtrace_reset_mode=simtrace_reset_mode,
        uhubctl_binary=uhubctl_binary,
        uhubctl_location=uhubctl_location,
        uhubctl_port=uhubctl_port,
        modem_diag_device=resolve_modem_diag_device(),
        apdu_timeout_ms=resolve_apdu_timeout_service_setting(),
        envelope_injection_enabled=bool(envelope_injection_enabled),
        documentation_path=bundle_path("guides", "HIL_BRIDGE_GUIDE.md"),
        environment_overrides=tuple(environment_overrides),
    )


def _ensure_hil_bridge_user_service(
    *,
    gsmtap_enabled: bool = True,
    gsmtap_capture_path: str = "",
    reader_index: Any = None,
    reader_name: Any = None,
    envelope_injection_enabled: bool = False,
) -> tuple[str, bool, str]:
    from yggdrasim_common.hil_bridge_runtime import (
        daemon_reload_user_services,
        disable_user_service,
        render_user_service_unit,
        write_user_service_if_changed,
    )

    options = _build_hil_bridge_service_options(
        gsmtap_enabled=gsmtap_enabled,
        gsmtap_capture_path=gsmtap_capture_path,
        reader_index=reader_index,
        reader_name=reader_name,
        envelope_injection_enabled=envelope_injection_enabled,
    )
    unit_text = render_user_service_unit(options)
    written_path, unit_changed = write_user_service_if_changed(
        unit_text,
        service_name=options.service_name,
    )
    if unit_changed:
        daemon_reload_user_services()
    try:
        disable_user_service(options.service_name)
    except (OSError, RuntimeError):
        pass
    return written_path, unit_changed, options.service_name


def _activate_hil_bridge_service(
    *,
    active_before: bool,
    needs_restart: bool,
    service_name: str,
) -> dict[str, Any]:
    from yggdrasim_common.hil_bridge_runtime import (
        clear_card_relay_state,
        clear_supervisor_state,
        restart_user_service,
        start_user_service,
        stop_user_service,
        wait_for_bridge_ready,
    )

    try:
        if active_before is False:
            clear_supervisor_state()
            clear_card_relay_state()
            start_user_service(service_name)
        elif needs_restart:
            clear_supervisor_state()
            clear_card_relay_state()
            restart_user_service(service_name)
        return wait_for_bridge_ready()
    except Exception:
        if active_before is False:
            try:
                stop_user_service(service_name)
            except (OSError, RuntimeError):
                pass
        raise


def _packet_summary_to_dict(
    row: Any,
    *,
    annotated_info: str = "",
    apdu_command_hex: str = "",
    apdu_response_hex: str = "",
) -> dict[str, Any]:
    payload = {
        "number": int(getattr(row, "number", 0) or 0),
        "time_text": str(getattr(row, "time_text", "") or ""),
        "wall_time_text": str(getattr(row, "wall_time_text", "") or ""),
        "epoch_time_text": str(getattr(row, "epoch_time_text", "") or ""),
        "source": str(getattr(row, "source", "") or ""),
        "destination": str(getattr(row, "destination", "") or ""),
        "protocol": str(getattr(row, "protocol", "") or ""),
        "length_text": str(getattr(row, "length_text", "") or ""),
        "info": str(getattr(row, "info", "") or ""),
        "annotated_info": str(annotated_info or ""),
        "udp_payload_hex": str(getattr(row, "udp_payload_hex", "") or ""),
        "gsmtap_uplink": _gsmtap_uplink(getattr(row, "udp_payload_hex", "") or ""),
    }
    if len(str(apdu_command_hex or "").strip()) > 0:
        payload["apdu_command_hex"] = str(apdu_command_hex or "").strip().upper()
    if len(str(apdu_response_hex or "").strip()) > 0:
        payload["apdu_response_hex"] = str(apdu_response_hex or "").strip().upper()
    return payload


def _gsmtap_uplink(udp_payload_hex: Any) -> bool | None:
    normalized = str(udp_payload_hex or "").strip().replace(":", "")
    if len(normalized) < 12:
        return None
    try:
        gsmtap_packet = bytes.fromhex(normalized)
    except ValueError:
        return None
    if len(gsmtap_packet) < 6:
        return None
    arfcn = int.from_bytes(gsmtap_packet[4:6], byteorder="big", signed=False)
    return bool(arfcn & 0x4000)


def _annotation_to_dict(annotation: Any) -> dict[str, Any]:
    if annotation is None:
        return {}
    active_timers: list[dict[str, Any]] = []
    for timer in getattr(annotation, "active_timers", ()) or ():
        active_timers.append({
            "timer_id": int(getattr(timer, "timer_id", 0) or 0),
            "configured_seconds": int(getattr(timer, "configured_seconds", 0) or 0),
            "remaining_seconds": int(getattr(timer, "remaining_seconds", 0) or 0),
            "display_label": str(getattr(timer, "display_label", "") or ""),
        })
    return {
        "frame_number": int(getattr(annotation, "frame_number", 0) or 0),
        "summary_suffix": str(getattr(annotation, "summary_suffix", "") or ""),
        "context_lines": [
            str(line or "") for line in (getattr(annotation, "context_lines", ()) or ())
        ],
        "active_channel_count": int(getattr(annotation, "active_channel_count", 0) or 0),
        "active_timer_count": int(getattr(annotation, "active_timer_count", 0) or 0),
        "active_timers": active_timers,
        "capture_time_seconds": getattr(annotation, "capture_time_seconds", None),
        "channel_session_id": getattr(annotation, "channel_session_id", None),
        "channel_number": getattr(annotation, "channel_number", None),
        "channel_poll_index": getattr(annotation, "channel_poll_index", None),
        "state_event": bool(getattr(annotation, "state_event", False)),
        "trace_group": str(getattr(annotation, "trace_group", "") or ""),
        "trace_label": str(getattr(annotation, "trace_label", "") or ""),
        "trace_operation": str(getattr(annotation, "trace_operation", "") or ""),
        "trace_path": str(getattr(annotation, "trace_path", "") or ""),
        "trace_status": str(getattr(annotation, "trace_status", "") or ""),
        "trace_parent_frame": getattr(annotation, "trace_parent_frame", None),
        "trace_related_frames": [
            int(frame_number)
            for frame_number in (getattr(annotation, "trace_related_frames", ()) or ())
        ],
        "trace_reason": str(getattr(annotation, "trace_reason", "") or ""),
        "card_session_index": int(getattr(annotation, "card_session_index", 1) or 1),
        "card_session_reset_reason": str(
            getattr(annotation, "card_session_reset_reason", "") or ""
        ),
        "card_session_iccid": str(getattr(annotation, "card_session_iccid", "") or ""),
        "card_session_imsi": str(getattr(annotation, "card_session_imsi", "") or ""),
    }


def _build_context_tree_payload(
    rows: list[Any],
    annotations: dict[int, Any],
) -> list[dict[str, Any]]:
    try:
        from Tools.HilBridge.live_decode_tui import (
            _SUMMARY_GROUP_ORDER,
            _summary_card_session_key,
            _summary_card_session_title,
            _summary_channel_poll_title,
            _summary_channel_session_key,
            _summary_group_name,
            _summary_partition_channel_rows,
            _summary_partition_poll_cycles_with_targets,
            _summary_partition_poll_rows_with_labels,
            _summary_frame_count_caption,
            _summary_partition_rows_by_card_session,
            _summary_poll_root_key,
            _summary_poll_root_title,
            _summary_poll_top_level_key,
            _summary_primary_text,
            _summary_secondary_text,
        )
    except Exception:
        return []

    items: list[dict[str, Any]] = []
    frame_seen: set[int] = set()

    def _frame_number(row: Any) -> int:
        return int(getattr(row, "number", 0) or 0)

    def _time_text(row: Any) -> str:
        wall_time = str(getattr(row, "wall_time_text", "") or "").strip()
        if len(wall_time) > 0:
            return wall_time
        return str(getattr(row, "time_text", "") or "").strip()

    def _append_header(
        *,
        depth: int,
        key: str,
        label: str,
        frame_count: int,
        group_name: str = "",
        kind: str = "header",
    ) -> None:
        # A category group carries a bare count in the TUI and every
        # structural node carries it in frames; the two trees read alike
        # only while the GUI keeps that split.
        if kind == "group":
            suffix = f" ({int(frame_count)})"
        else:
            suffix = _summary_frame_count_caption(int(frame_count))
        items.append({
            "kind": kind,
            "depth": int(depth),
            "key": str(key or label),
            "label": str(label or ""),
            "frame_count": int(frame_count),
            "display": f"{label}{suffix}",
            "group_name": str(group_name or ""),
        })

    def _append_frame(row: Any, annotation: Any, *, depth: int, group_name: str) -> None:
        frame_number = _frame_number(row)
        if frame_number <= 0:
            return
        frame_seen.add(frame_number)
        secondary = _summary_secondary_text(row, annotation)
        items.append({
            "kind": "frame",
            "depth": int(depth),
            "frame_number": frame_number,
            "group_name": str(group_name or ""),
            "time_text": _time_text(row),
            "protocol": str(getattr(row, "protocol", "") or ""),
            "primary": str(_summary_primary_text(row, annotation) or ""),
            "secondary": "" if secondary is None else str(secondary),
        })

    def _render_context_section(section_rows: list[Any], key_prefix: str, depth: int) -> None:
        grouped_rows: dict[str, list[Any]] = {}
        for row in section_rows:
            frame_number = _frame_number(row)
            annotation = annotations.get(frame_number)
            group_name = str(_summary_group_name(row, annotation) or "Other APDU")
            grouped_rows.setdefault(group_name, []).append(row)

        channel_group_rows = grouped_rows.get("Channels", [])
        unbound_channel_rows: list[Any] = []
        if len(channel_group_rows) > 0:
            session_buckets, unbound_channel_rows = _summary_partition_channel_rows(
                channel_group_rows,
                annotations,
            )
            poll_buckets = _summary_partition_poll_rows_with_labels(
                session_buckets,
                annotations,
            )
            poll_cycles = _summary_partition_poll_cycles_with_targets(
                poll_buckets,
                annotations,
            )
            poll_root_frame_count = sum(
                len(session_rows)
                for _cycle_index, poll_targets in poll_cycles
                for _target_key, _target_title, poll_sessions in poll_targets
                for _session_id, _title, session_rows in poll_sessions
            )
            if poll_root_frame_count > 0:
                _append_header(
                    depth=depth,
                    key=f"{key_prefix}{_summary_poll_root_key()}",
                    label=_summary_poll_root_title(),
                    frame_count=poll_root_frame_count,
                    group_name="Channels",
                    kind="poll_group",
                )
            for cycle_index, poll_targets in poll_cycles:
                poll_frame_count = sum(
                    len(session_rows)
                    for _target_key, _target_title, poll_sessions in poll_targets
                    for _sid, _title, session_rows in poll_sessions
                )
                poll_key = f"{key_prefix}{_summary_poll_top_level_key(cycle_index)}"
                poll_title = _summary_channel_poll_title(cycle_index)
                _append_header(
                    depth=depth + 1,
                    key=poll_key,
                    label=poll_title,
                    frame_count=poll_frame_count,
                    group_name="Channels",
                    kind="poll",
                )
                for target_key, target_title, poll_sessions in poll_targets:
                    target_frame_count = sum(
                        len(session_rows)
                        for _session_id, _title, session_rows in poll_sessions
                    )
                    _append_header(
                        depth=depth + 2,
                        key=f"{poll_key}/{target_key}",
                        label=target_title,
                        frame_count=target_frame_count,
                        group_name="Channels",
                        kind="poll_target",
                    )
                    for session_id, session_title, session_rows in poll_sessions:
                        session_key = f"{key_prefix}{_summary_channel_session_key(session_id)}"
                        _append_header(
                            depth=depth + 3,
                            key=session_key,
                            label=session_title,
                            frame_count=len(session_rows),
                            group_name="Channels",
                            kind="session",
                        )
                        for session_row in session_rows:
                            session_annotation = annotations.get(_frame_number(session_row))
                            _append_frame(
                                session_row,
                                session_annotation,
                                depth=depth + 4,
                                group_name="Channels",
                            )

        ordered_groups = [
            group for group in _SUMMARY_GROUP_ORDER if group in grouped_rows
        ]
        ordered_groups.extend(
            group for group in grouped_rows if group not in ordered_groups
        )
        for group_name in ordered_groups:
            if group_name == "Channels":
                continue
            group_rows = grouped_rows.get(group_name, [])
            group_key = f"{key_prefix}{group_name}"
            _append_header(
                depth=depth,
                key=group_key,
                label=group_name,
                frame_count=len(group_rows),
                group_name=group_name,
                kind="group",
            )
            for row in group_rows:
                annotation = annotations.get(_frame_number(row))
                _append_frame(row, annotation, depth=depth + 1, group_name=group_name)

        for row in unbound_channel_rows:
            if _frame_number(row) in frame_seen:
                continue
            annotation = annotations.get(_frame_number(row))
            _append_frame(row, annotation, depth=depth, group_name="Channels")

    if len(rows) == 0:
        return []

    (
        card_session_rows,
        card_session_reasons,
        card_session_iccids,
        card_session_imsis,
    ) = _summary_partition_rows_by_card_session(rows, annotations)
    if len(card_session_rows) <= 1:
        # Use the card session's own key namespace even while it is the
        # only one. Switching from "" to "CARDSESSION::n/" the moment a
        # second session appears invalidates every key in the client's
        # open/closed map, so the whole tree collapsed at exactly the
        # moment a reset produced something worth looking at.
        if len(card_session_rows) == 1:
            only_index, only_rows = card_session_rows[0]
            _render_context_section(
                only_rows,
                f"{_summary_card_session_key(only_index)}/",
                0,
            )
        else:
            _render_context_section(rows, "", 0)
        return items

    for card_session_index, session_rows in card_session_rows:
        session_key = _summary_card_session_key(card_session_index)
        session_title = _summary_card_session_title(
            card_session_index,
            card_session_reasons.get(int(card_session_index), ""),
            card_session_iccids.get(int(card_session_index), ""),
            card_session_imsis.get(int(card_session_index), ""),
        )
        _append_header(
            depth=0,
            key=session_key,
            label=session_title,
            frame_count=len(session_rows),
            group_name="Card Session",
            kind="card_session",
        )
        _render_context_section(session_rows, f"{session_key}/", 1)
    return items


def _prune_context_tree_to_frames(
    items: list[dict[str, Any]],
    visible_frames: set[int],
) -> list[dict[str, Any]]:
    """Keep the frames in ``visible_frames`` and the headers above them.

    The tree is grouped over the whole retained capture so the poll
    numbering and the card-session wrappers match the TUI; only the
    window of frames the client asked for is sent.
    """
    pruned: list[dict[str, Any]] = []
    header_stack: list[list[Any]] = []
    for item in items:
        depth = int(item.get("depth", 0) or 0)
        while len(header_stack) > 0 and int(header_stack[-1][0]) >= depth:
            header_stack.pop()
        if str(item.get("kind", "")) == "frame":
            if int(item.get("frame_number", 0) or 0) not in visible_frames:
                continue
            for entry in header_stack:
                if bool(entry[2]):
                    continue
                pruned.append(entry[1])
                entry[2] = True
            pruned.append(item)
            continue
        header_stack.append([depth, item, False])
    return pruned


def _bounded_decode_limit(limit: Any = None) -> int:
    try:
        limit_i = int(limit) if limit is not None else _DEFAULT_DECODE_LIMIT
    except (TypeError, ValueError):
        limit_i = _DEFAULT_DECODE_LIMIT
    if limit_i <= 0:
        return _DEFAULT_DECODE_LIMIT
    return min(limit_i, _MAX_DECODE_LIMIT)


def _build_replay_engine(keybag_path: str) -> tuple[Any, dict[str, Any]]:
    normalized_keybag = str(keybag_path or "").strip()
    if len(normalized_keybag) == 0:
        return None, {
            "source_path": "",
            "session_count": 0,
            "error_text": "",
        }
    from Tools.HilBridge.scp_replay import (
        ScpReplayEngine,
        load_keybag,
        load_keybag_safe,
    )

    summary = load_keybag_safe(normalized_keybag)
    summary_payload = {
        "source_path": str(getattr(summary, "source_path", normalized_keybag) or ""),
        "session_count": int(getattr(summary, "session_count", 0) or 0),
        "error_text": str(getattr(summary, "error_text", "") or ""),
    }
    if summary_payload["session_count"] <= 0:
        return None, summary_payload
    try:
        return ScpReplayEngine(load_keybag(normalized_keybag)), summary_payload
    except Exception as error:  # noqa: BLE001 - malformed optional keybag
        summary_payload["session_count"] = 0
        summary_payload["error_text"] = f"Replay engine init failed: {error}"
        return None, summary_payload


# ----------------------------------------------------------------------
# Decode snapshot cache
# ----------------------------------------------------------------------
#
# tshark cannot seek: every spawn parses the whole pcap. The GUI polls
# ``hil.decode_snapshot`` every 700 ms, so without a cache a busy session
# paid one full decode per poll for the summaries plus three more for the
# selected frame's detail, hex and field ranges. The capture written by
# the supervisor is append-only, so frames already parsed never change;
# the cache re-reads only frames past the last one it holds and forgets
# everything when the path changes or the file shrinks or is rewritten.

_DECODE_ROWS_CACHE_MAX = 20000
_DECODE_DETAIL_CACHE_MAX = 32


@dataclass
class _DecodeCaptureCache:
    capture_path: str = ""
    capture_size: int = -1
    capture_mtime: float = -1.0
    tshark_binary: str = ""
    decode_rule: str = ""
    rows: list[Any] = dataclass_field(default_factory=list)
    summary_error: str = ""
    annotations_key: tuple[Any, ...] = ()
    annotations: dict[int, Any] = dataclass_field(default_factory=dict)
    # One item per retained row plus its headers, so the tree is bounded
    # by _DECODE_ROWS_CACHE_MAX the same way ``rows`` is.
    context_tree_key: tuple[Any, ...] = ()
    context_tree: list[dict[str, Any]] = dataclass_field(default_factory=list)
    detail: "OrderedDict[int, tuple[Any, ...]]" = dataclass_field(default_factory=OrderedDict)
    replay_key: tuple[Any, ...] = ()
    replay_engine: Any = None
    replay_summary: dict[str, Any] = dataclass_field(default_factory=dict)


_DECODE_CACHE_LOCK = threading.Lock()
_DECODE_CACHE = _DecodeCaptureCache()


def _decode_cache_matches(cache: _DecodeCaptureCache, path: str, tshark_binary: str, decode_rule: str) -> bool:
    return (
        cache.capture_path == path
        and cache.tshark_binary == tshark_binary
        and cache.decode_rule == decode_rule
        and cache.capture_size >= 0
    )


def _decode_cache_reset(cache: _DecodeCaptureCache, path: str, tshark_binary: str, decode_rule: str) -> None:
    cache.capture_path = path
    cache.capture_size = -1
    cache.capture_mtime = -1.0
    cache.tshark_binary = tshark_binary
    cache.decode_rule = decode_rule
    cache.rows = []
    cache.summary_error = ""
    cache.annotations_key = ()
    cache.annotations = {}
    cache.context_tree_key = ()
    cache.context_tree = []
    cache.detail = OrderedDict()


def _cached_packet_summaries(
    path: str,
    *,
    capture_size: int,
    capture_mtime: float,
    tshark_binary: str,
    decode_rule: str,
    reader: Callable[..., tuple[list[Any], str]],
) -> tuple[list[Any], str, bool]:
    """Return ``(rows, summary_error, changed)`` for the capture.

    ``changed`` is False when the cache already held this exact file
    state, so callers can skip recomputing derived data.
    """
    with _DECODE_CACHE_LOCK:
        cache = _DECODE_CACHE
        same_capture = _decode_cache_matches(cache, path, tshark_binary, decode_rule)
        if (
            same_capture
            and cache.capture_size == capture_size
            and abs(cache.capture_mtime - capture_mtime) < 0.000001
        ):
            return list(cache.rows), cache.summary_error, False
        # Incremental only while the file grows; a same-size mtime bump or
        # a shrink means the capture was rewritten and nothing carries over.
        incremental = same_capture and capture_size > cache.capture_size and len(cache.rows) > 0
        if not incremental:
            _decode_cache_reset(cache, path, tshark_binary, decode_rule)
        after_frame = int(cache.rows[-1].number) if incremental else None
        new_rows, summary_error = reader(
            path,
            tshark_binary=tshark_binary,
            decode_rule=decode_rule,
            after_frame=after_frame,
        )
        if incremental:
            merged = list(cache.rows)
            merged.extend(
                row for row in new_rows if int(getattr(row, "number", 0) or 0) > after_frame
            )
        else:
            merged = list(new_rows)
        if len(merged) > _DECODE_ROWS_CACHE_MAX:
            merged = merged[-_DECODE_ROWS_CACHE_MAX:]
        cache.rows = merged
        cache.summary_error = str(summary_error or "")
        cache.capture_size = int(capture_size)
        cache.capture_mtime = float(capture_mtime)
        return list(merged), cache.summary_error, True


def _cached_replay_engine(keybag_path: str) -> tuple[Any, dict[str, Any]]:
    """Memoize ``_build_replay_engine`` on the keybag path and mtime."""
    normalized = str(keybag_path or "").strip()
    mtime = 0.0
    if len(normalized) > 0:
        try:
            mtime = float(os.path.getmtime(normalized))
        except OSError:
            mtime = 0.0
    key = (normalized, mtime)
    with _DECODE_CACHE_LOCK:
        cache = _DECODE_CACHE
        if cache.replay_key == key:
            return cache.replay_engine, dict(cache.replay_summary)
    engine, summary = _build_replay_engine(normalized)
    with _DECODE_CACHE_LOCK:
        cache = _DECODE_CACHE
        cache.replay_key = key
        cache.replay_engine = engine
        cache.replay_summary = dict(summary)
    return engine, dict(summary)


def _cached_packet_annotations(
    rows: list[Any],
    *,
    replay_engine: Any,
    builder: Callable[..., dict[int, Any]],
) -> dict[int, Any]:
    """Replay the stateful annotations only when the rows or keybag moved."""
    last_number = int(getattr(rows[-1], "number", 0) or 0) if len(rows) > 0 else 0
    with _DECODE_CACHE_LOCK:
        cache = _DECODE_CACHE
        key = (len(rows), last_number, cache.replay_key)
        if cache.annotations_key == key:
            return cache.annotations
    annotations = builder(list(rows), replay_engine=replay_engine)
    with _DECODE_CACHE_LOCK:
        cache = _DECODE_CACHE
        cache.annotations_key = key
        cache.annotations = annotations
    return annotations


def _cached_context_tree(
    rows: list[Any],
    annotations: dict[int, Any],
    *,
    after_frame: int,
) -> list[dict[str, Any]]:
    """Group the retained capture once per annotation replay."""
    last_number = int(getattr(rows[-1], "number", 0) or 0) if len(rows) > 0 else 0
    with _DECODE_CACHE_LOCK:
        cache = _DECODE_CACHE
        key = (len(rows), last_number, int(after_frame), cache.annotations_key)
        if cache.context_tree_key == key:
            return cache.context_tree
    context_tree = _build_context_tree_payload(rows, annotations)
    with _DECODE_CACHE_LOCK:
        cache = _DECODE_CACHE
        cache.context_tree_key = key
        cache.context_tree = context_tree
    return context_tree


def _cached_frame_detail(
    path: str,
    frame_number: int,
    *,
    tshark_binary: str,
    decode_rule: str,
    read_detail: Callable[..., tuple[str, str]],
    read_hex: Callable[..., tuple[str, str]],
    read_ranges: Callable[..., tuple[list[dict[str, Any]], str]],
) -> tuple[str, str, str, str, list[dict[str, Any]], str]:
    """Return the decoded detail, hex dump and field ranges for one frame.

    A frame's bytes never change once written, so a hit is served without
    spawning tshark; misses are stored in a small LRU that the summary
    cache clears whenever the capture is reset.
    """
    with _DECODE_CACHE_LOCK:
        cache = _DECODE_CACHE
        if _decode_cache_matches(cache, path, tshark_binary, decode_rule):
            hit = cache.detail.get(int(frame_number))
            if hit is not None:
                cache.detail.move_to_end(int(frame_number))
                return hit
    detail_text, detail_error = read_detail(
        path, frame_number, tshark_binary=tshark_binary, decode_rule=decode_rule
    )
    bytes_text, bytes_error = read_hex(
        path, frame_number, tshark_binary=tshark_binary, decode_rule=decode_rule
    )
    ranges, ranges_error = read_ranges(
        path, frame_number, tshark_binary=tshark_binary, decode_rule=decode_rule
    )
    entry = (detail_text, detail_error, bytes_text, bytes_error, ranges, ranges_error)
    if not (detail_error or bytes_error or ranges_error):
        with _DECODE_CACHE_LOCK:
            cache = _DECODE_CACHE
            if _decode_cache_matches(cache, path, tshark_binary, decode_rule):
                cache.detail[int(frame_number)] = entry
                while len(cache.detail) > _DECODE_DETAIL_CACHE_MAX:
                    cache.detail.popitem(last=False)
    return entry


def _decode_cache_unchanged_selection(
    path: str,
    *,
    capture_size: int,
    capture_mtime: float,
    tshark_binary: str,
    decode_rule: str,
    known_capture_size: int | None,
    known_capture_mtime: float | None,
    requested_frame: int | None,
) -> int | None:
    """Return the frame a full pass would select if nothing changed.

    Returns None whenever the caller's known file state or the warm cache
    disagree with the file on disk, so the caller must take the full path.
    """
    if known_capture_size is None or known_capture_mtime is None:
        return None
    if known_capture_size != capture_size or abs(known_capture_mtime - capture_mtime) >= 0.000001:
        return None
    with _DECODE_CACHE_LOCK:
        cache = _DECODE_CACHE
        if not _decode_cache_matches(cache, path, tshark_binary, decode_rule):
            return None
        if cache.capture_size != capture_size or abs(cache.capture_mtime - capture_mtime) >= 0.000001:
            return None
        if len(cache.rows) == 0:
            return None
        if requested_frame is not None:
            numbers = {int(getattr(row, "number", 0) or 0) for row in cache.rows}
            return requested_frame if requested_frame in numbers else None
        return int(getattr(cache.rows[-1], "number", 0) or 0)
def _dispatch_decode_snapshot(
    ctx: ActionContext,
    *,
    capture_path: Any = None,
    selected_frame: Any = None,
    keybag_path: Any = None,
    limit: Any = None,
    include_detail: Any = None,
    include_annotations: Any = None,
    after_frame: Any = None,
    context_after_frame: Any = None,
    known_capture_size: Any = None,
    known_capture_mtime: Any = None,
    known_detail_frame: Any = None,
) -> dict[str, Any]:
    del ctx
    try:
        from Tools.HilBridge.live_decode_state import (
            _parse_exchange_from_udp_payload_hex,
            annotate_packet_summary,
            build_stateful_packet_annotations,
        )
        from Tools.HilBridge.live_decode_view import (
            DEFAULT_DECODE_RULE,
            read_packet_detail,
            read_packet_field_ranges,
            read_packet_hex,
            read_packet_summaries,
            resolve_tshark_binary,
        )
        from Tools.HilBridge.scp_replay import try_autodiscover_sidecar_keybag
    except Exception as error:  # noqa: BLE001
        return {
            "ok": False,
            "rows": [],
            "annotations": {},
            "context_tree": [],
            "detail": "",
            "bytes": "",
            "detail_ranges": [],
            "include_detail": True,
            "include_annotations": True,
            "not_modified": False,
            "note": f"decoder unavailable: {type(error).__name__}: {error}",
        }

    capture_resolution = _prepare_decode_capture(capture_path)
    resolved_capture_path = str(capture_resolution.get("capture_path") or "")
    capture_source = str(capture_resolution.get("capture_source") or "local")
    remote_capture = dict(capture_resolution.get("remote_capture") or {})
    target_path = Path(resolved_capture_path)
    capture_exists = target_path.is_file()
    capture_size = 0
    capture_mtime = 0.0
    if capture_exists:
        try:
            stat_result = target_path.stat()
            capture_size = int(stat_result.st_size)
            capture_mtime = float(stat_result.st_mtime)
        except OSError:
            capture_exists = False
    tshark_binary = resolve_tshark_binary()
    if len(tshark_binary) == 0:
        return {
            "ok": False,
            "capture_path": resolved_capture_path,
            "capture_source": capture_source,
            "remote_capture": remote_capture,
            "capture_exists": capture_exists,
            "capture_size": capture_size,
            "capture_mtime": capture_mtime,
            "rows": [],
            "annotations": {},
            "context_tree": [],
            "detail": "",
            "bytes": "",
            "detail_ranges": [],
            "selected_frame": None,
            "include_detail": True,
            "include_annotations": True,
            "not_modified": False,
            "note": "tshark is not available.",
        }
    include_detail_bool = True
    if include_detail is not None:
        include_detail_bool = str(include_detail).strip().lower() not in {
            "",
            "0",
            "false",
            "no",
            "off",
        }
    include_annotations_bool = True
    if include_annotations is not None:
        include_annotations_bool = str(include_annotations).strip().lower() not in {
            "",
            "0",
            "false",
            "no",
            "off",
        }
    after_frame_i = 0
    try:
        after_frame_i = max(0, int(after_frame or 0))
    except (TypeError, ValueError):
        after_frame_i = 0
    context_after_frame_i = 0
    try:
        context_after_frame_i = max(0, int(context_after_frame or 0))
    except (TypeError, ValueError):
        context_after_frame_i = 0
    known_capture_size_i: int | None = None
    known_capture_mtime_f: float | None = None
    try:
        if known_capture_size is not None:
            known_capture_size_i = int(known_capture_size)
    except (TypeError, ValueError):
        known_capture_size_i = None
    try:
        if known_capture_mtime is not None:
            known_capture_mtime_f = float(known_capture_mtime)
    except (TypeError, ValueError):
        known_capture_mtime_f = None
    if capture_exists is False or capture_size <= 24:
        remote_error = str(remote_capture.get("error") or "").strip()
        note = "capture is empty or not available yet."
        if capture_source == "local" and bool(remote_capture.get("configured")) and len(remote_error) > 0:
            note = f"remote capture unavailable: {remote_error}"
        return {
            "ok": True,
            "capture_path": resolved_capture_path,
            "capture_source": capture_source,
            "remote_capture": remote_capture,
            "capture_exists": capture_exists,
            "capture_size": capture_size,
            "capture_mtime": capture_mtime,
            "tshark_binary": tshark_binary,
            "rows": [],
            "annotations": {},
            "context_tree": [],
            "detail": "",
            "bytes": "",
            "detail_ranges": [],
            "selected_frame": None,
            "include_detail": include_detail_bool,
            "include_annotations": include_annotations_bool,
            "incremental": after_frame_i > 0,
            "after_frame": after_frame_i,
            "not_modified": False,
            "note": note,
        }
    if (
        not include_detail_bool
        and known_capture_size_i == capture_size
        and known_capture_mtime_f is not None
        and abs(known_capture_mtime_f - capture_mtime) < 0.000001
    ):
        return {
            "ok": True,
            "capture_path": resolved_capture_path,
            "capture_source": capture_source,
            "remote_capture": remote_capture,
            "capture_exists": True,
            "capture_size": capture_size,
            "capture_mtime": capture_mtime,
            "tshark_binary": tshark_binary,
            "decode_rule": DEFAULT_DECODE_RULE,
            "row_count": 0,
            "returned_count": 0,
            "limit": _bounded_decode_limit(limit),
            "selected_frame": None,
            "rows": [],
            "annotations": {},
            "context_tree": [],
            "include_detail": include_detail_bool,
            "include_annotations": include_annotations_bool,
            "incremental": after_frame_i > 0,
            "after_frame": after_frame_i,
            "not_modified": True,
            "detail": "",
            "bytes": "",
            "detail_ranges": [],
            "keybag": {},
            "note": "",
        }

    requested_frame_i: int | None = None
    try:
        if selected_frame is not None and str(selected_frame).strip() != "":
            requested_frame_i = int(selected_frame)
    except (TypeError, ValueError):
        requested_frame_i = None
    known_detail_frame_i = 0
    try:
        known_detail_frame_i = max(0, int(known_detail_frame or 0))
    except (TypeError, ValueError):
        known_detail_frame_i = 0
    row_limit = _bounded_decode_limit(limit)
    # Warm-cache fast path: the file is exactly what the caller and the
    # cache already hold, and the caller already has the decoded detail
    # for the frame a full pass would select. Nothing to decode.
    unchanged_selection = _decode_cache_unchanged_selection(
        resolved_capture_path,
        capture_size=capture_size,
        capture_mtime=capture_mtime,
        tshark_binary=tshark_binary,
        decode_rule=DEFAULT_DECODE_RULE,
        known_capture_size=known_capture_size_i,
        known_capture_mtime=known_capture_mtime_f,
        requested_frame=requested_frame_i,
    )
    if (
        include_detail_bool
        and unchanged_selection is not None
        and known_detail_frame_i > 0
        and unchanged_selection == known_detail_frame_i
    ):
        return {
            "ok": True,
            "capture_path": resolved_capture_path,
            "capture_source": capture_source,
            "remote_capture": remote_capture,
            "capture_exists": True,
            "capture_size": capture_size,
            "capture_mtime": capture_mtime,
            "tshark_binary": tshark_binary,
            "decode_rule": DEFAULT_DECODE_RULE,
            "row_count": 0,
            "returned_count": 0,
            "limit": row_limit,
            "selected_frame": unchanged_selection,
            "selected_auto": requested_frame_i is None,
            "rows": [],
            "annotations": {},
            "context_tree": [],
            "include_detail": include_detail_bool,
            "include_annotations": include_annotations_bool,
            "incremental": after_frame_i > 0,
            "after_frame": after_frame_i,
            "not_modified": True,
            "detail": "",
            "bytes": "",
            "detail_ranges": [],
            "keybag": {},
            "note": "",
        }

    rows, summary_error, _ = _cached_packet_summaries(
        resolved_capture_path,
        capture_size=capture_size,
        capture_mtime=capture_mtime,
        tshark_binary=tshark_binary,
        decode_rule=DEFAULT_DECODE_RULE,
        reader=read_packet_summaries,
    )
    if after_frame_i > 0:
        returned_source_rows = [
            row for row in rows if int(getattr(row, "number", 0) or 0) > after_frame_i
        ]
    else:
        returned_source_rows = list(rows)
    returned_rows = list(returned_source_rows[-row_limit:])
    # A catch-up poll after a quiet tab can find far more new frames than
    # the row limit. Tail-slicing them is the right thing to send, but
    # dropping the oldest without saying so leaves a hole in the middle of
    # the list that reads as a gap in the card's traffic.
    # Only a catch-up delta has a gap to report. On a full fetch the tail
    # window is the ordinary view of a long capture, not frames lost
    # between polls, and reporting it turns every reload into a warning.
    dropped_frames = (
        max(0, len(returned_source_rows) - len(returned_rows))
        if after_frame_i > 0
        else 0
    )
    dropped_through_frame = 0
    if dropped_frames > 0:
        dropped_through_frame = int(
            getattr(returned_source_rows[dropped_frames - 1], "number", 0) or 0
        )
    # Poll numbering, the DNS/eIM session titles and the card-session
    # wrappers are all derived from the rows the grouping is handed, so a
    # window narrower than the capture renumbers "Poll 7" to "Poll 1" and
    # drops every wrapper the TUI shows. Group over everything retained
    # past the live baseline and send only the window.
    context_history_rows = [
        row for row in rows if int(getattr(row, "number", 0) or 0) > context_after_frame_i
    ]
    context_rows = context_history_rows[-row_limit:]
    keybag_summary: dict[str, Any] = {}
    annotations: dict[int, Any] = {}
    if include_annotations_bool:
        resolved_keybag_path = str(keybag_path or "").strip()
        if len(resolved_keybag_path) == 0:
            resolved_keybag_path = str(
                try_autodiscover_sidecar_keybag(resolved_capture_path) or ""
            ).strip()
        replay_engine, keybag_summary = _cached_replay_engine(resolved_keybag_path)
        # Always replay from the first cached frame: secure-messaging and
        # channel state established before a baseline still governs how
        # later frames decode.
        annotations = _cached_packet_annotations(
            rows,
            replay_engine=replay_engine,
            builder=build_stateful_packet_annotations,
        )

    rows_payload: list[dict[str, Any]] = []
    annotations_payload: dict[str, dict[str, Any]] = {}
    for row in returned_rows:
        frame_number = int(row.number)
        annotation = annotations.get(frame_number)
        annotated_row = annotate_packet_summary(row, annotation) if annotation is not None else row
        exchange = _parse_exchange_from_udp_payload_hex(
            str(getattr(row, "udp_payload_hex", "") or "")
        )
        rows_payload.append(
            _packet_summary_to_dict(
                row,
                annotated_info=str(getattr(annotated_row, "info", "") or ""),
                apdu_command_hex=(
                    exchange.command.hex().upper() if exchange is not None else ""
                ),
                apdu_response_hex=(
                    exchange.response.hex().upper() if exchange is not None else ""
                ),
            )
        )
        if include_annotations_bool:
            annotations_payload[str(frame_number)] = _annotation_to_dict(annotation)
    if include_annotations_bool:
        for row in context_rows:
            frame_number = int(row.number)
            if str(frame_number) in annotations_payload:
                continue
            annotations_payload[str(frame_number)] = _annotation_to_dict(
                annotations.get(frame_number)
            )
    context_tree = (
        _prune_context_tree_to_frames(
            _cached_context_tree(
                context_history_rows,
                annotations,
                after_frame=context_after_frame_i,
            ),
            {int(getattr(row, "number", 0) or 0) for row in context_rows},
        )
        if include_annotations_bool
        else []
    )

    selected_frame_i: int | None = requested_frame_i
    frame_numbers = {int(row.number) for row in returned_rows}
    if selected_frame_i not in frame_numbers:
        if include_detail_bool and len(returned_rows) > 0:
            selected_frame_i = int(returned_rows[-1].number)
        elif include_detail_bool and requested_frame_i is None and len(rows) > 0:
            # Incremental poll that brought no new frames while the caller
            # follows the tail: it may still lack the tail frame's detail
            # (deferred while frames were streaming), so serve that frame.
            selected_frame_i = int(rows[-1].number)
        else:
            selected_frame_i = None
    selected_auto = selected_frame_i is not None and selected_frame_i != requested_frame_i

    detail_text = ""
    detail_error = ""
    bytes_text = ""
    bytes_error = ""
    detail_ranges: list[dict[str, Any]] = []
    detail_ranges_error = ""
    if include_detail_bool and selected_frame_i is not None:
        (
            detail_text,
            detail_error,
            bytes_text,
            bytes_error,
            detail_ranges,
            detail_ranges_error,
        ) = _cached_frame_detail(
            resolved_capture_path,
            selected_frame_i,
            tshark_binary=tshark_binary,
            decode_rule=DEFAULT_DECODE_RULE,
            read_detail=read_packet_detail,
            read_hex=read_packet_hex,
            read_ranges=read_packet_field_ranges,
        )

    note_parts: list[str] = []
    if len(summary_error.strip()) > 0:
        note_parts.append(summary_error.strip())
    remote_error = str(remote_capture.get("error") or "").strip()
    if capture_source == "local" and bool(remote_capture.get("configured")) and len(remote_error) > 0:
        note_parts.append(f"remote capture unavailable: {remote_error}")
    if len(detail_error.strip()) > 0:
        note_parts.append(f"detail: {detail_error.strip()}")
    if len(bytes_error.strip()) > 0:
        note_parts.append(f"bytes: {bytes_error.strip()}")
    if len(detail_ranges_error.strip()) > 0:
        note_parts.append(f"field ranges: {detail_ranges_error.strip()}")

    return {
        "ok": True,
        "capture_path": resolved_capture_path,
        "capture_source": capture_source,
        "remote_capture": remote_capture,
        "capture_exists": True,
        "capture_size": capture_size,
        "capture_mtime": capture_mtime,
        "tshark_binary": tshark_binary,
        "decode_rule": DEFAULT_DECODE_RULE,
        "row_count": len(rows),
        "returned_count": len(rows_payload),
        "limit": row_limit,
        "selected_frame": selected_frame_i,
        "selected_auto": selected_auto,
        "rows": rows_payload,
        "annotations": annotations_payload,
        "context_tree": context_tree,
        "include_detail": include_detail_bool,
        "include_annotations": include_annotations_bool,
        "incremental": after_frame_i > 0,
        "after_frame": after_frame_i,
        "dropped_frames": dropped_frames,
        "dropped_through_frame": dropped_through_frame,
        "not_modified": False,
        "detail": detail_text,
        "bytes": bytes_text,
        "detail_ranges": detail_ranges,
        "keybag": keybag_summary,
        "note": " | ".join(note_parts),
    }


# ----------------------------------------------------------------------
# Streaming dispatcher
# ----------------------------------------------------------------------


async def _dispatch_watch_supervisor(
    ctx: ActionContext,
    *,
    interval_ms: Any = None,
    cycles: Any = None,
) -> AsyncIterator[dict[str, Any]]:
    """Poll the supervisor state every ``interval_ms`` and stream diffs."""
    interval_i = int(interval_ms) if interval_ms is not None else 1000
    cycles_i = int(cycles) if cycles is not None else 30
    if interval_i < 100:
        interval_i = 100
    if cycles_i <= 0:
        cycles_i = 1

    yield {
        "level": "info",
        "message": (
            f"starting supervisor watcher: interval_ms={interval_i} "
            f"cycles={cycles_i}"
        ),
    }

    previous_state: dict[str, Any] = {}
    for cycle_index in range(1, cycles_i + 1):
        snapshot = _load_supervisor_snapshot()
        state = snapshot["state"] if snapshot["state_exists"] else {}
        changes = _diff_state(previous_state, state)
        message = (
            f"cycle {cycle_index}/{cycles_i}: "
            + ("; ".join(changes) if changes else "no change")
        )
        yield {
            "level": "info",
            "message": message,
            "state": state,
            "state_mtime": snapshot["state_mtime"],
            "state_exists": snapshot["state_exists"],
        }
        previous_state = dict(state)
        if cycle_index < cycles_i:
            try:
                await asyncio.sleep(interval_i / 1000.0)
            except asyncio.CancelledError:
                yield {
                    "level": "done",
                    "message": "supervisor watcher cancelled.",
                    "final_state": previous_state,
                }
                return
    yield {
        "level": "done",
        "message": "supervisor watcher finished.",
        "final_state": previous_state,
    }


# ----------------------------------------------------------------------
# Spec registration
# ----------------------------------------------------------------------


SUPERVISOR_STATUS_SPEC = ActionSpec(
    id="hil.supervisor_status",
    subsystem="HIL",
    title="Supervisor status",
    description=(
        "Snapshot the HIL bridge supervisor state JSON. Shows USB "
        "presence, bridge / REMSIM pids, and the last reconciliation "
        "reason. No external dependencies; safe to run even when the "
        "supervisor is not running (returns a clear 'no state yet')."
    ),
    inputs=(),
    output_kind="key_value_lines",
    dispatcher=_dispatch_supervisor_status,
    requires_card=False,
    streams=False,
    tags=("hil", "supervisor", "status"),
)


BRIDGE_STATUS_SPEC = ActionSpec(
    id="hil.bridge_status",
    subsystem="HIL",
    title="Bridge relay status",
    description=(
        "Probe the live bridge relay status URL published in "
        "hil_bridge_card_relay.json. Returns the raw JSON payload "
        "(reader, slot, remote APDU client, etc.) or a friendly error "
        "when the bridge is not yet up."
    ),
    inputs=(),
    output_kind="json",
    dispatcher=_dispatch_bridge_status,
    requires_card=False,
    streams=False,
    tags=("hil", "bridge", "status"),
)


WATCH_SUPERVISOR_SPEC = ActionSpec(
    id="hil.watch_supervisor",
    subsystem="HIL",
    title="Watch supervisor",
    description=(
        "Stream supervisor state changes at a fixed cadence. Each cycle "
        "emits one event with the current state + a diff of the "
        "important fields (status, USB presence, bridge/REMSIM pids)."
    ),
    inputs=(
        ActionField(
            name="interval_ms",
            label="Poll interval (ms)",
            kind="int",
            required=False,
            default=1000,
            min_value=100,
            help="Time between supervisor state reads (minimum 100 ms).",
        ),
        ActionField(
            name="cycles",
            label="Cycles",
            kind="int",
            required=False,
            default=30,
            min_value=1,
            help="How many polls to run before the stream closes.",
        ),
    ),
    output_kind="log_stream",
    dispatcher=_dispatch_watch_supervisor,
    requires_card=False,
    streams=True,
    tags=("hil", "supervisor", "watch"),
)


DECODE_SNAPSHOT_SPEC = ActionSpec(
    id="hil.decode_snapshot",
    subsystem="HIL",
    title="Decode snapshot",
    description=(
        "Read the active GSMTAP capture with tshark and return packet "
        "summaries, stateful APDU context, decoded detail, and bytes for "
        "the selected frame."
    ),
    inputs=(
        ActionField(
            name="capture_path",
            label="Capture path",
            kind="path",
            required=False,
            placeholder="(auto-detect live capture)",
            help="Optional pcap/pcapng path. Blank uses the active supervisor capture path.",
        ),
        ActionField(
            name="selected_frame",
            label="Selected frame",
            kind="int",
            required=False,
            min_value=1,
            help="Frame number to load in the decoded detail and byte panes.",
        ),
        ActionField(
            name="keybag_path",
            label="Keybag path",
            kind="path",
            required=False,
            placeholder="(auto-detect sibling keybag)",
            help="Optional HIL keybag JSON used for secure-messaging replay annotations.",
        ),
        ActionField(
            name="limit",
            label="Packet limit",
            kind="int",
            required=False,
            default=_DEFAULT_DECODE_LIMIT,
            min_value=1,
            max_value=_MAX_DECODE_LIMIT,
            help="Maximum packet rows to return to the GUI.",
        ),
        ActionField(
            name="include_detail",
            label="Include decoded detail",
            kind="bool",
            required=False,
            default=True,
            help="When disabled, return packet summaries without decoded field and byte panes.",
        ),
        ActionField(
            name="include_annotations",
            label="Include context annotations",
            kind="bool",
            required=False,
            default=True,
            help="When disabled, skip stateful APDU context annotations for lightweight polling.",
        ),
        ActionField(
            name="after_frame",
            label="After frame",
            kind="int",
            required=False,
            min_value=0,
            help="Return only packet summaries with frame.number greater than this value.",
        ),
        ActionField(
            name="context_after_frame",
            label="Context after frame",
            kind="int",
            required=False,
            min_value=0,
            help="Build the context tree from packets after this baseline frame.",
        ),
        ActionField(
            name="known_capture_size",
            label="Known capture size",
            kind="int",
            required=False,
            min_value=0,
            help="Capture size already held by the caller for not-modified checks.",
        ),
        ActionField(
            name="known_capture_mtime",
            label="Known capture mtime",
            kind="float",
            required=False,
            help="Capture modification time already held by the caller for not-modified checks.",
        ),
        ActionField(
            name="known_detail_frame",
            label="Known detail frame",
            kind="int",
            required=False,
            min_value=0,
            help=(
                "Frame whose decoded detail the caller already holds. With an "
                "unchanged capture the snapshot returns not_modified instead of "
                "re-decoding that frame."
            ),
        ),
    ),
    output_kind="json",
    dispatcher=_dispatch_decode_snapshot,
    requires_card=False,
    streams=False,
    tags=("hil", "decode", "tshark", "pcap"),
)


# ----------------------------------------------------------------------
# PC/SC reader enumeration
# ----------------------------------------------------------------------


def _dispatch_list_readers(ctx: ActionContext) -> dict[str, Any]:
    """List every PC/SC reader visible to this process."""
    try:
        from smartcard.System import readers as list_pcsc_readers
    except ImportError as error:
        return {
            "ok": False,
            "count": 0,
            "rows": [],
            "headers": ["index", "name"],
            "note": f"pyscard not installed: {error}",
        }
    try:
        reader_objs = list(list_pcsc_readers() or [])
    except Exception as error:  # noqa: BLE001
        return {
            "ok": False,
            "count": 0,
            "rows": [],
            "headers": ["index", "name"],
            "note": f"pcsc enumeration failed: {type(error).__name__}: {error}",
        }
    rows = [{"index": index, "name": str(reader)} for index, reader in enumerate(reader_objs)]
    return {
        "ok": True,
        "count": len(rows),
        "rows": rows,
        "headers": ["index", "name"],
        "note": f"{len(rows)} PC/SC reader(s) visible.",
    }


# ----------------------------------------------------------------------
# Systemd user service control
# ----------------------------------------------------------------------


_SERVICE_ACTIONS_READ_ONLY: tuple[str, ...] = ("status",)
_SERVICE_ACTIONS_SAFE: tuple[str, ...] = ("start", "restart", "enable-now")
_SERVICE_ACTIONS_DESTRUCTIVE: tuple[str, ...] = ("stop", "disable")
_SERVICE_ACTIONS_ALL: tuple[str, ...] = (
    _SERVICE_ACTIONS_READ_ONLY
    + _SERVICE_ACTIONS_SAFE
    + _SERVICE_ACTIONS_DESTRUCTIVE
    + ("daemon-reload", "install")
)


def _dispatch_service_status(
    ctx: ActionContext,
    *,
    service_name: Any = None,
) -> dict[str, Any]:
    """Query the systemd-user service state for the bridge."""
    from yggdrasim_common.hil_bridge_runtime import (
        DEFAULT_SERVICE_NAME,
        query_user_service_state,
    )

    service = str(service_name or "").strip() or DEFAULT_SERVICE_NAME
    try:
        payload = query_user_service_state(service)
    except Exception as error:  # noqa: BLE001
        return {
            "ok": False,
            "service": service,
            "raw": {},
            "note": f"query failed: {type(error).__name__}: {error}",
        }
    lines: list[dict[str, str]] = []
    lines.append({"key": "Service", "value": service})
    for field in ("LoadState", "ActiveState", "SubState", "UnitFileState", "Description"):
        if field in payload:
            lines.append({"key": field, "value": str(payload.get(field) or "-")})
    return {
        "ok": True,
        "service": service,
        "lines": lines,
        "raw": payload,
        "note": "ok",
    }


def _dispatch_service_control(
    ctx: ActionContext,
    *,
    action: Any = None,
    service_name: Any = None,
    confirm: Any = None,
) -> dict[str, Any]:
    """Run one of the supported systemd user-service actions."""
    from yggdrasim_common.hil_bridge_runtime import (
        DEFAULT_SERVICE_NAME,
        clear_card_relay_state,
        clear_supervisor_state,
        daemon_reload_user_services,
        disable_user_service,
        enable_now_user_service,
        install_user_service,
        query_user_service_state,
        restart_user_service,
        start_user_service,
        stop_user_service,
    )

    action_s = str(action or "").strip().lower()
    if action_s not in _SERVICE_ACTIONS_ALL:
        raise ValueError(
            "action must be one of: " + ", ".join(_SERVICE_ACTIONS_ALL)
        )
    service = str(service_name or "").strip() or DEFAULT_SERVICE_NAME
    destructive = action_s in _SERVICE_ACTIONS_DESTRUCTIVE
    if destructive and bool(confirm) is False:
        raise ValueError(f"confirm must be true -- '{action_s}' is destructive.")

    def _clear_remote_attachment_state() -> None:
        try:
            from yggdrasim_common.gui_server.actions import card_bridge as cb

            cb._clear_remote_hil_attachment_state()
        except Exception:  # noqa: BLE001 - best-effort stale UI state cleanup
            pass

    try:
        if action_s == "status":
            query_user_service_state(service)
        elif action_s == "start":
            start_user_service(service)
        elif action_s == "restart":
            restart_user_service(service)
        elif action_s == "enable-now":
            enable_now_user_service(service)
        elif action_s == "stop":
            stop_user_service(service)
            if service == DEFAULT_SERVICE_NAME:
                clear_card_relay_state()
                clear_supervisor_state()
                _clear_remote_attachment_state()
        elif action_s == "disable":
            disable_user_service(service)
        elif action_s == "daemon-reload":
            daemon_reload_user_services()
        elif action_s == "install":
            try:
                from yggdrasim_common.hil_bridge_runtime import (
                    render_user_service_unit,
                )

                options = _build_hil_bridge_service_options()
                unit_text = render_user_service_unit(options)
                install_user_service(unit_text, service_name=service)
                daemon_reload_user_services()
            except Exception as error:  # noqa: BLE001
                return {
                    "ok": False,
                    "service": service,
                    "action": action_s,
                    "note": f"install failed: {type(error).__name__}: {error}",
                }
    except Exception as error:  # noqa: BLE001
        return {
            "ok": False,
            "service": service,
            "action": action_s,
            "note": f"{type(error).__name__}: {error}",
        }
    try:
        from yggdrasim_common.gui_server.lifecycle import (
            register_gui_service,
            unregister_gui_service,
        )

        if action_s in ("start", "restart", "enable-now"):
            register_gui_service(service)
        elif action_s in ("stop", "disable"):
            unregister_gui_service(service)
    except Exception:  # noqa: BLE001 - cleanup registration is best-effort
        pass

    post_state: dict[str, Any] = {}
    try:
        post_state = query_user_service_state(service)
    except Exception:  # noqa: BLE001
        post_state = {}

    return {
        "ok": True,
        "service": service,
        "action": action_s,
        "state": post_state,
        "note": f"{action_s} dispatched on {service}.",
    }


def _dispatch_session_start(
    ctx: ActionContext,
    *,
    mode: Any = None,
    reader_index: Any = None,
    reader_name: Any = None,
    allow_envelope_injection: Any = None,
) -> dict[str, Any]:
    """Start the supervised HIL session for the selected GUI attach mode.

    *allow_envelope_injection* starts the bridge with
    ``--allow-envelope-injection`` (off unless given true): the operator's
    own choice for this start, as on the bridge's command line. A running
    session started the other way is restarted, since the unit changes.
    """
    from yggdrasim_common.hil_bridge_runtime import (
        DEFAULT_SERVICE_NAME,
        query_user_service_state,
        read_supervisor_state,
    )

    mode_s = _normalize_session_mode(mode)
    reader_index_s = str(reader_index or "").strip()
    reader_name_s = str(reader_name or "").strip()
    gsmtap_enabled = mode_s != _HIL_SESSION_MODE_RAW
    envelope_injection_enabled = _truthy_switch(allow_envelope_injection)
    if gsmtap_enabled:
        remote_capture = _sync_remote_decode_capture_if_available()
        if bool(remote_capture.get("ok")):
            return {
                "ok": True,
                "mode": "remote",
                "service": "remote HIL rig",
                "unit_path": "",
                "unit_changed": False,
                "capture_path": str(remote_capture.get("capture_path") or ""),
                "capture_source": "remote",
                "remote_capture": remote_capture,
                "gsmtap_enabled": True,
                "active_before": True,
                "needs_restart": False,
                "status": {
                    "cardBackend": "remote",
                    "reader": "remote HIL rig",
                },
                "note": "Attached to remote HIL GSMTAP capture.",
            }
    capture_path = _default_decode_capture_path() if gsmtap_enabled else ""
    service_state = query_user_service_state(DEFAULT_SERVICE_NAME)
    active_before = str(service_state.get("activeState", "") or "").strip() == "active"
    supervisor_state = read_supervisor_state()
    bridge_command = supervisor_state.get("bridgeCommand", [])
    active_gsmtap_enabled = _bridge_command_uses_gsmtap(bridge_command)
    active_capture_path = _extract_bridge_command_capture_path(bridge_command)
    active_reader_name = str(supervisor_state.get("readerName", "") or "").strip()
    try:
        active_reader_index = int(supervisor_state.get("readerIndex", 0) or 0)
    except (TypeError, ValueError):
        active_reader_index = 0
    try:
        requested_reader_index = int(reader_index_s) if len(reader_index_s) > 0 else None
    except (TypeError, ValueError):
        requested_reader_index = None

    try:
        unit_path, unit_changed, service_name = _ensure_hil_bridge_user_service(
            gsmtap_enabled=gsmtap_enabled,
            gsmtap_capture_path=capture_path,
            reader_index=reader_index_s,
            reader_name=reader_name_s,
            envelope_injection_enabled=envelope_injection_enabled,
        )
    except Exception as error:  # noqa: BLE001
        return {
            "ok": False,
            "mode": mode_s,
            "capture_path": capture_path,
            "service": DEFAULT_SERVICE_NAME,
            "note": f"could not prepare HIL service: {type(error).__name__}: {error}",
        }

    needs_restart = bool(
        active_before
        and (
            unit_changed
            or (
                active_gsmtap_enabled is not None
                and bool(active_gsmtap_enabled) != bool(gsmtap_enabled)
            )
            or str(active_capture_path or "").strip() != str(capture_path or "").strip()
            or (
                len(reader_name_s) > 0
                and active_reader_name != reader_name_s
            )
            or (
                requested_reader_index is not None
                and active_reader_index != requested_reader_index
            )
        )
    )
    try:
        status_payload = _activate_hil_bridge_service(
            active_before=active_before,
            needs_restart=needs_restart,
            service_name=service_name,
        )
    except Exception as error:  # noqa: BLE001
        return {
            "ok": False,
            "mode": mode_s,
            "service": service_name,
            "unit_path": unit_path,
            "unit_changed": unit_changed,
            "capture_path": capture_path,
            "gsmtap_enabled": gsmtap_enabled,
            "active_before": active_before,
            "needs_restart": needs_restart,
            "note": f"could not start HIL session: {type(error).__name__}: {error}",
        }
    try:
        from yggdrasim_common.gui_server.lifecycle import register_gui_service

        register_gui_service(service_name)
    except Exception:  # noqa: BLE001 - cleanup registration is best-effort
        pass

    if active_before and needs_restart:
        note = "HIL session restarted for the selected capture mode."
    elif active_before:
        note = "HIL session already active."
    else:
        note = "HIL session started."
    return {
        "ok": True,
        "mode": mode_s,
        "service": service_name,
        "unit_path": unit_path,
        "unit_changed": unit_changed,
        "capture_path": capture_path,
        "gsmtap_enabled": gsmtap_enabled,
        "reader_index": reader_index_s,
        "reader_name": reader_name_s,
        "envelope_injection_enabled": envelope_injection_enabled,
        "active_before": active_before,
        "needs_restart": needs_restart,
        "status": status_payload,
        "note": note,
    }


def _dispatch_session_stop(
    ctx: ActionContext,
    *,
    confirm: Any = None,
) -> dict[str, Any]:
    """Stop the supervised HIL session."""
    if bool(confirm) is False:
        raise ValueError("confirm must be true -- stopping HIL releases the bridge service.")

    from yggdrasim_common.hil_bridge_runtime import (
        DEFAULT_SERVICE_NAME,
        clear_card_relay_state,
        clear_supervisor_state,
        query_user_service_state,
        stop_user_service,
    )

    try:
        stop_user_service(DEFAULT_SERVICE_NAME)
        clear_card_relay_state()
        clear_supervisor_state()
        try:
            from yggdrasim_common.gui_server.actions import card_bridge as cb

            cb._clear_remote_hil_attachment_state()
        except Exception:  # noqa: BLE001 - best-effort stale UI state cleanup
            pass
    except Exception as error:  # noqa: BLE001
        return {
            "ok": False,
            "service": DEFAULT_SERVICE_NAME,
            "note": f"could not stop HIL session: {type(error).__name__}: {error}",
        }
    try:
        from yggdrasim_common.gui_server.lifecycle import unregister_gui_service

        unregister_gui_service(DEFAULT_SERVICE_NAME)
    except Exception:  # noqa: BLE001 - cleanup registration is best-effort
        pass
    state = query_user_service_state(DEFAULT_SERVICE_NAME)
    return {
        "ok": True,
        "service": DEFAULT_SERVICE_NAME,
        "state": state,
        "note": "HIL session stopped.",
    }


LIST_READERS_SPEC = ActionSpec(
    id="hil.list_readers",
    subsystem="HIL",
    title="List PC/SC readers",
    description=(
        "Enumerate every PC/SC reader visible to the current process. "
        "Use this to populate the ``YGGDRASIM_HIL_READER_INDEX`` flag or "
        "pin a specific slot in the supervisor config."
    ),
    inputs=(),
    output_kind="table",
    dispatcher=_dispatch_list_readers,
    requires_card=False,
    streams=False,
    tags=("hil", "readers", "pcsc"),
)


SERVICE_STATUS_SPEC = ActionSpec(
    id="hil.service_status",
    subsystem="HIL",
    title="Service status",
    description=(
        "Query the systemd user service unit for the HIL bridge and "
        "return LoadState / ActiveState / SubState / UnitFileState. Pure "
        "diagnostic read."
    ),
    inputs=(
        ActionField(
            name="service_name",
            label="Service name",
            kind="string",
            required=False,
            placeholder="(leave blank for the default)",
            help="Override the service unit name if you installed a custom one.",
        ),
    ),
    output_kind="key_value_lines",
    dispatcher=_dispatch_service_status,
    requires_card=False,
    streams=False,
    tags=("hil", "systemd", "status"),
)


SERVICE_CONTROL_SPEC = ActionSpec(
    id="hil.service_control",
    subsystem="HIL",
    title="Service control",
    description=(
        "Run a systemd user-service action against the HIL bridge unit. "
        "Destructive operations (stop / disable) require the confirm "
        "checkbox. 'install' writes the unit file from the default "
        "options and then reloads the user daemon."
    ),
    inputs=(
        ActionField(
            name="action",
            label="Action",
            kind="enum",
            required=True,
            choices=list(_SERVICE_ACTIONS_ALL),
            help="systemctl --user verb to run against the bridge service.",
        ),
        ActionField(
            name="service_name",
            label="Service name",
            kind="string",
            required=False,
            placeholder="(leave blank for the default)",
            help="Override the service unit name if you installed a custom one.",
        ),
        ActionField(
            name="confirm",
            label="I understand this may stop the bridge",
            kind="bool",
            required=False,
            default=False,
            help="Must be true to run stop / disable.",
        ),
    ),
    output_kind="json",
    dispatcher=_dispatch_service_control,
    requires_card=False,
    streams=False,
    tags=("hil", "systemd", "control"),
)


SESSION_START_SPEC = ActionSpec(
    id="hil.session_start",
    subsystem="HIL",
    title="Start HIL session",
    description=(
        "Prepare and start the supervised HIL bridge session. The decoded "
        "mode enables GSMTAP pcap capture for the GUI dissector; raw mode "
        "keeps only the APDU trace stream."
    ),
    inputs=(
        ActionField(
            name="mode",
            label="Attach mode",
            kind="enum",
            required=False,
            default=_HIL_SESSION_MODE_DECODED,
            choices=list(_HIL_SESSION_MODES),
            help="decoded = GUI dissector + raw APDU trace; raw = raw trace only; raw_wireshark = GSMTAP capture compatible with Wireshark.",
        ),
        ActionField(
            name="reader_name",
            label="Reader name",
            kind="string",
            required=False,
            help="Filled by the GUI top-bar reader selection.",
        ),
        ActionField(
            name="reader_index",
            label="Reader index",
            kind="int",
            required=False,
            min_value=0,
            help="Legacy fallback; reader_name takes precedence when supplied.",
        ),
        ActionField(
            name="allow_envelope_injection",
            label="Allow ENVELOPE injection",
            kind="bool",
            required=False,
            default=False,
            help=(
                "Start the bridge with --allow-envelope-injection: POST /envelope puts one SMS-PP "
                "download of this machine's (the Local OTA platform's bridge route) on the card "
                "while a board is in a card session. Off by default."
            ),
        ),
    ),
    output_kind="json",
    dispatcher=_dispatch_session_start,
    requires_card=False,
    streams=False,
    tags=("hil", "session", "start"),
)


SESSION_STOP_SPEC = ActionSpec(
    id="hil.session_stop",
    subsystem="HIL",
    title="Stop HIL session",
    description=(
        "Stop the supervised HIL bridge session and release the bridge "
        "service. Requires confirmation because it disrupts the live modem/card path."
    ),
    inputs=(
        ActionField(
            name="confirm",
            label="I understand this stops the HIL session",
            kind="bool",
            required=True,
            default=False,
            help="Must be true to stop the HIL bridge service.",
        ),
    ),
    output_kind="json",
    dispatcher=_dispatch_session_stop,
    requires_card=False,
    streams=False,
    tags=("hil", "session", "stop"),
)


# ----------------------------------------------------------------------
# Bridge configuration
# ----------------------------------------------------------------------


def _dispatch_bridge_config(
    ctx: ActionContext,
    *,
    host: Any = None,
    port: Any = None,
    reader_index: Any = None,
    reader_name: Any = None,
    apply: Any = None,
) -> dict[str, Any]:
    """Show the effective BridgeConfig and optionally apply overrides."""
    from Tools.HilBridge.router import BridgeConfig
    from yggdrasim_common.hil_bridge_runtime import (
        read_supervisor_state,
        supervisor_state_path,
    )

    try:
        state = read_supervisor_state() or {}
        bridge_cfg = state.get("bridgeConfig") or {}
    except Exception:  # noqa: BLE001
        bridge_cfg = {}

    host_s = str(host or "").strip()
    port_s = str(port or "").strip()
    reader_idx_s = str(reader_index or "").strip()
    reader_name_s = str(reader_name or "").strip()
    apply_b = bool(apply)

    current = BridgeConfig(
        listen_host=str(bridge_cfg.get("listenHost", "127.0.0.1")),
        listen_port=int(bridge_cfg.get("listenPort", 9997)),
        reader_index=int(bridge_cfg.get("readerIndex", 0)),
        reader_name=str(bridge_cfg.get("readerName", "")),
    )

    if apply_b:
        if len(host_s) > 0:
            current = BridgeConfig(
                listen_host=host_s,
                listen_port=current.listen_port,
                reader_index=current.reader_index,
                reader_name=current.reader_name,
            )
        if len(port_s) > 0:
            current = BridgeConfig(
                listen_host=current.listen_host,
                listen_port=int(port_s),
                reader_index=current.reader_index,
                reader_name=current.reader_name,
            )
        if len(reader_idx_s) > 0:
            current = BridgeConfig(
                listen_host=current.listen_host,
                listen_port=current.listen_port,
                reader_index=int(reader_idx_s),
                reader_name=current.reader_name,
            )
        if len(reader_name_s) > 0:
            current = BridgeConfig(
                listen_host=current.listen_host,
                listen_port=current.listen_port,
                reader_index=current.reader_index,
                reader_name=reader_name_s,
            )

    lines: list[dict[str, str]] = []
    lines.append({"key": "Listen host", "value": current.listen_host})
    lines.append({"key": "Listen port", "value": str(current.listen_port)})
    lines.append({"key": "Reader index", "value": str(current.reader_index)})
    lines.append({"key": "Reader name", "value": current.reader_name or "(first available)"})
    lines.append({"key": "State file", "value": supervisor_state_path()})
    lines.append({"key": "Applied", "value": "yes" if apply_b else "no (read-only snapshot)"})

    return {
        "ok": True,
        "lines": lines,
        "config": {
            "listen_host": current.listen_host,
            "listen_port": current.listen_port,
            "reader_index": current.reader_index,
            "reader_name": current.reader_name,
        },
        "applied": apply_b,
        "note": (
            "Configuration applied -- restart the bridge for changes to take effect."
            if apply_b
            else "Configuration snapshot (read-only)."
        ),
    }


BRIDGE_CONFIG_SPEC = ActionSpec(
    id="hil.bridge_config",
    subsystem="HIL",
    title="Bridge configuration",
    description=(
        "Show the effective HIL bridge configuration. Optionally apply "
        "overrides for host, port, and reader selection."
    ),
    inputs=(
        ActionField(
            name="host",
            label="Listen host",
            kind="string",
            required=False,
            placeholder="127.0.0.1",
            help="Bind address for the RSPRO control port.",
        ),
        ActionField(
            name="port",
            label="Listen port",
            kind="int",
            required=False,
            default=9997,
            min_value=1,
            help="RSPRO control port.",
        ),
        ActionField(
            name="reader_index",
            label="Reader index",
            kind="int",
            required=False,
            min_value=0,
            help="Zero-based PC/SC reader index.",
        ),
        ActionField(
            name="reader_name",
            label="Reader name",
            kind="string",
            required=False,
            help="PC/SC reader name substring match.",
        ),
        ActionField(
            name="apply",
            label="Apply changes",
            kind="bool",
            required=False,
            default=False,
            help="Check to write the supplied values to the effective config.",
        ),
    ),
    output_kind="key_value_lines",
    dispatcher=_dispatch_bridge_config,
    requires_card=False,
    streams=False,
    tags=("hil", "bridge", "config"),
)


# ----------------------------------------------------------------------
# Bridge / Supervisor launch
# ----------------------------------------------------------------------


def _dispatch_bridge_launch(
    ctx: ActionContext,
    *,
    confirm: Any = None,
) -> dict[str, Any]:
    if bool(confirm) is False:
        raise ValueError("confirm must be true -- launching the bridge starts a long-running subprocess.")

    import subprocess
    import shlex

    cmd = build_module_command("Tools.HilBridge.main")
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except Exception as error:  # noqa: BLE001
        return {
            "ok": False,
            "pid": 0,
            "command": " ".join(shlex.quote(p) for p in cmd),
            "note": f"failed to start bridge: {type(error).__name__}: {error}",
        }
    try:
        from yggdrasim_common.gui_server.lifecycle import register_gui_subprocess

        register_gui_subprocess("HIL bridge", proc)
    except Exception:  # noqa: BLE001 - cleanup registration is best-effort
        pass

    return {
        "ok": True,
        "pid": proc.pid,
        "command": " ".join(shlex.quote(p) for p in cmd),
        "note": f"Bridge launched (pid={proc.pid}). Check supervisor status for readiness.",
    }


BRIDGE_LAUNCH_SPEC = ActionSpec(
    id="hil.bridge_launch",
    subsystem="HIL",
    title="Launch bridge",
    description=(
        "Start the HIL bridge as a detached background subprocess. "
        "The bridge serves RSPRO + APDU relay on the configured ports. "
        "Destructive if a bridge is already running -- stop it first."
    ),
    inputs=(
        ActionField(
            name="confirm",
            label="I understand this launches a subprocess",
            kind="bool",
            required=True,
            default=False,
            help="Must be true to proceed.",
        ),
    ),
    output_kind="json",
    dispatcher=_dispatch_bridge_launch,
    requires_card=False,
    streams=False,
    tags=("hil", "bridge", "launch"),
)


def _dispatch_supervisor_launch(
    ctx: ActionContext,
    *,
    confirm: Any = None,
) -> dict[str, Any]:
    if bool(confirm) is False:
        raise ValueError("confirm must be true -- launching the supervisor starts a long-running subprocess.")

    import subprocess
    import shlex

    cmd = build_module_command("Tools.HilBridge.supervisor")
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except Exception as error:  # noqa: BLE001
        return {
            "ok": False,
            "pid": 0,
            "command": " ".join(shlex.quote(p) for p in cmd),
            "note": f"failed to start supervisor: {type(error).__name__}: {error}",
        }
    try:
        from yggdrasim_common.gui_server.lifecycle import register_gui_subprocess

        register_gui_subprocess("HIL supervisor", proc)
    except Exception:  # noqa: BLE001 - cleanup registration is best-effort
        pass

    return {
        "ok": True,
        "pid": proc.pid,
        "command": " ".join(shlex.quote(p) for p in cmd),
        "note": f"Supervisor launched (pid={proc.pid}). Use 'Watch supervisor' to monitor state.",
    }


SUPERVISOR_LAUNCH_SPEC = ActionSpec(
    id="hil.supervisor_launch",
    subsystem="HIL",
    title="Launch supervisor",
    description=(
        "Start the HIL bridge supervisor as a detached background "
        "subprocess. The supervisor manages the bridge + REMSIM client "
        "lifecycle and publishes state to runtime/state/hil_bridge_supervisor.json."
    ),
    inputs=(
        ActionField(
            name="confirm",
            label="I understand this launches a subprocess",
            kind="bool",
            required=True,
            default=False,
            help="Must be true to proceed.",
        ),
    ),
    output_kind="json",
    dispatcher=_dispatch_supervisor_launch,
    requires_card=False,
    streams=False,
    tags=("hil", "supervisor", "launch"),
)


get_registry().register(SUPERVISOR_STATUS_SPEC)
get_registry().register(BRIDGE_STATUS_SPEC)
get_registry().register(WATCH_SUPERVISOR_SPEC)
get_registry().register(DECODE_SNAPSHOT_SPEC)
get_registry().register(LIST_READERS_SPEC)
get_registry().register(SERVICE_STATUS_SPEC)
get_registry().register(SERVICE_CONTROL_SPEC)
get_registry().register(SESSION_START_SPEC)
get_registry().register(SESSION_STOP_SPEC)
get_registry().register(BRIDGE_CONFIG_SPEC)
get_registry().register(BRIDGE_LAUNCH_SPEC)
get_registry().register(SUPERVISOR_LAUNCH_SPEC)
