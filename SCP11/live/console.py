# -----------------------------------------------------------------------------
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.
#
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
# -----------------------------------------------------------------------------

"""SCP11 eSIM management relay console shell."""

import atexit
import hashlib
import io
import os
import re
import shlex
import shutil
import socket
import ssl
import sys
import traceback
from contextlib import contextmanager, redirect_stdout
from urllib.parse import urlparse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

try:
    from yggdrasim_common.hil_bridge_runtime import hil_bridge_warning_text
except Exception:
    def hil_bridge_warning_text() -> str:
        return ""
try:
    from smartcard.Exceptions import SmartcardException
except Exception:
    class SmartcardException(Exception):
        """Stand-in when pyscard is absent; nothing raises it then."""
from yggdrasim_common import reader_locks
from yggdrasim_common.apdu_chunking import MAX_SHORT_APDU_DATA, cla_for_logical_channel, plan_chunked_apdus
from yggdrasim_common.reader_locks import ReaderBusyError
from yggdrasim_common.batch_outcome import RULE_STREAM, BatchOutcome
from yggdrasim_common.command_log import (
    LOG_FLAG_HELP,
    log_flag_present,
    run_with_command_log,
)
from yggdrasim_common.plugin_runtime import extend_target_with_plugins
from yggdrasim_common.process_debug import (
    GLOBAL_DEBUG_ENV,
    is_global_debug_enabled,
    set_global_debug,
)
from yggdrasim_common.cancellation import cancel_event_for
from yggdrasim_common.quit_control import quit_all
from yggdrasim_common.runtime_paths import ensure_runtime_dir
from yggdrasim_common.stk_terminal import drain_proactive_commands, terminal_profile_apdu
from yggdrasim_common.euicc_issuer import (
    format_ecasd_issuer_display,
    infer_ecasd_issuer_from_eid,
)
from SCP11.shared.certificate_view import format_certificate_rows
from SCP11.shared.eim_configuration_data import TERMINAL_CAPABILITY_LPAD_IPAD
from SCP11.shared.certificate_view import get_certs_rows
from SCP11.shared.gsma_error_codes import describe_sgp22_notification_sent_result
from SCP11.shared.gsma_error_codes import describe_sgp22_profile_state_result
from SCP11.shared.profile_info import split_profile_info_list
from SCP11.shared.profile_targeting import resolve_profile_target_identifier
from SCP11.shared.tls_helpers import create_introspection_context
from SCP11.transport import complete_response_data
from SCP11.transport import exchange_with_length_correction

try:
    from SCP03.core.utils import TlvParser
except Exception:
    TlvParser = None

try:
    from SCP03.config import Config as SCP03Config
except Exception:
    SCP03Config = None

from SCP11.shared.device_inventory_support import EidInventoryNamespace

try:
    from SCP03.logic.euicc_info2 import build_euicc_info2_detail_lines
    from SCP03.logic.euicc_info2 import decode_ipa_mode
except Exception:
    build_euicc_info2_detail_lines = None
    decode_ipa_mode = None

try:
    from SCP03.logic.sgp32_decode import decode_eim_configuration_entries
    from SCP03.logic.sgp32_decode import decode_euicc_info1_summary
    from SCP03.logic.sgp32_decode import decode_get_certs_response
    from SCP03.logic.sgp32_decode import decode_notifications_response
    from SCP03.logic.sgp32_decode import decode_rat_rules
except Exception:
    decode_eim_configuration_entries = None
    decode_euicc_info1_summary = None
    decode_get_certs_response = None
    decode_notifications_response = None
    decode_rat_rules = None

try:
    from SCP03.logic.sgp22 import Sgp22Manager
except Exception:
    Sgp22Manager = None

try:
    import readline
except ImportError:
    readline = None


def _encode_length(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    if length <= 0xFF:
        return bytes([0x81, length])
    return bytes([0x82, (length >> 8) & 0xFF, length & 0xFF])


def _build_tlv(tag: bytes, value: bytes) -> bytes:
    return tag + _encode_length(len(value)) + value


class CardTransportUnavailable(RuntimeError):
    """The per-command PC/SC transport could not be rebuilt, so the command did not start."""


# Failures a command may end with while the shell goes on: a dropped PC/SC
# handle or a lost card (OSError, SmartcardException), an operator-visible
# runtime failure (RuntimeError, CardTransportUnavailable included) or a
# rejected value (ValueError). Anything else is a defect and still propagates.
_COMMAND_RUNTIME_ERRORS = (OSError, RuntimeError, ValueError, SmartcardException)


class _SCP03RelayTransportAdapter:
    def __init__(self, apdu_channel: Any):
        self._apdu_channel = apdu_channel
        self.debug = False

    def reset(self) -> None:
        reset_method = getattr(self._apdu_channel, "reset", None)
        if callable(reset_method):
            reset_method()

    def is_connected(self) -> bool:
        is_connected = getattr(self._apdu_channel, "is_connected", None)
        if callable(is_connected):
            return bool(is_connected())
        return True

    def transmit(self, apdu_hex: str, silent: bool = False) -> Tuple[bytes, int, int]:
        """Transmit a C-APDU over the live SCP11 transport and return the R-APDU."""

        def exchange(command: bytes, log_name: str) -> Tuple[bytes, int, int]:
            return self._exchange(command, log_name, silent)

        command, response, sw1, sw2 = exchange_with_length_correction(
            exchange,
            bytes.fromhex(apdu_hex),
            "SCP03",
        )
        # '9Fxx' announces response data the way '61xx' does for SIM-class commands.
        return complete_response_data(
            exchange,
            command,
            response,
            sw1,
            sw2,
            "SCP03",
            continuation_sw1=(0x61, 0x9F),
        )

    def _exchange(self, apdu: bytes, log_name: str, silent: bool) -> Tuple[bytes, int, int]:
        exchange_method = getattr(self._apdu_channel, "exchange", None)
        if callable(exchange_method):
            if silent:
                with redirect_stdout(io.StringIO()):
                    return exchange_method(apdu, log_name)
            return exchange_method(apdu, log_name)

        send_method = getattr(self._apdu_channel, "send")
        if silent:
            with redirect_stdout(io.StringIO()):
                response = send_method(apdu, log_name)
        else:
            response = send_method(apdu, log_name)
        return response, 0x90, 0x00


# SGP.22 v3.1 §5.7.15: a ProfileInfoListRequest carrying no tag list returns
# only the default ProfileInfo set ('5A', '4F', '9F70', '90', '91', '92',
# '93', '94', '95'). Every other member -- profile policy rules '99', the
# SGP.32 fallbackAttribute '9F26' -- is omitted unless the '5C' tag list names
# it, so 'BF2D00' can never answer whether a Profile is the Fallback Profile.
# The list names exactly what this console renders; icon '94' alone would add
# up to 1024 bytes per Profile that nothing here displays.
PROFILE_INFO_TAG_LIST = bytes.fromhex("5A4F9F7090919295999F269F679F7B")
DEVICE_FUNCTION_USAGE = "DEVICE-FUNCTION rollback|fallback|return [refresh=yes|no] [report=yes|no]"
DEVICE_FUNCTIONS = ("rollback", "fallback", "return")
EIM_LISTEN_USAGE = (
    "EIM-LISTEN [port=<n>] [calls=<n>] [idle=<seconds>] [notifications=deliver|keep] "
    "[host=<address> cert=<pem> key=<pem> client-ca=<pem>]"
)
EIM_LISTEN_CERT_USAGE = "EIM-LISTEN-CERT <host name or address>... [out=<directory>]"


def _profile_esim_port(value: Any) -> Optional[int]:
    """enabledOnEsimPort ('9F24') as a port number; None when absent or malformed."""
    if not isinstance(value, bytes) or len(value) == 0 or len(value) > 2:
        return None
    return int.from_bytes(value, "big")


def _on_esim_port(channel: Any) -> bool:
    """True when the channel's connection is a port of a card session with LSIs in use."""
    from yggdrasim_common.esim_ports import port_view_of

    view = port_view_of(getattr(channel, "_conn", None))
    return view is not None and view.esim_session.lsi_usable()


@dataclass
class ProfileRow:
    iccid: str
    state: str
    profile_class: str
    nickname: str
    aid: str
    # SGP.32 §2.11.1.1 fallbackAttribute, tag '9F26'. Without it set on some
    # Profile, ES10b.ExecuteFallbackMechanism answers fallbackNotAvailable.
    # ``None`` means the eUICC was never asked for the tag -- an eUICC that
    # rejects the tag list is not the same as one reporting no Fallback
    # Profile, and the listing must not render the two alike.
    fallback: Optional[bool] = None
    # SGP.32 §2.11.1.1 fallbackAllowed, tag '9F67': whether the Profile Owner
    # authorises this Profile to become the Fallback Profile. It is OPTIONAL
    # rather than DEFAULT, and §3.4.6 step 4 stops with 'fallbackNotAllowed(2)'
    # when the flag is absent *or* FALSE -- so a tag that was never asked for
    # and a withheld authorisation are different answers and render differently.
    fallback_allowed: Optional[bool] = None
    # SGP.22 v3.1 §5.7.15 enabledOnEsimPort, tag '9F24': the eSIM Port of a Profile enabled
    # under MEP; asked for only on a port of a card session (yggdrasim_common/esim_ports.py).
    esim_port: Optional[int] = None


@dataclass
class ProfileMetadataView:
    iccid: str
    aid: str
    state: str
    profile_class: str
    nickname: str
    service_provider: str
    profile_name: str
    profile_policy_rules_hex: str
    additional_fields: List[Tuple[str, str]] = field(default_factory=list)
    # enabledOnEsimPort, tag '9F24' (SGP.22 v3.1 §5.7.15).
    esim_port: Optional[int] = None


class SessionPolicy:
    """Command-scoped session reset policy.

    A command dispatched by :class:`SCP11Console` is classified into one of
    three buckets that govern how much of the card session is torn down
    before the handler runs. The policy is applied by
    :meth:`SCP11Console._enter_command_session` immediately prior to the
    handler invocation.

    ``SHARED``
        Local-only or read-only commands that must not perturb the live
        card session (e.g. ``HELP``, ``GET-ES9``). No reset is performed.

    ``SOFT_RESET``
        Card-touching commands that are safe to share transport and
        logical channels, but must start with clean ephemeral crypto /
        STK state. Ephemeral fields on ``orchestrator.state`` are
        zeroed and STK per-flow histories are cleared. The ES10b
        logical channel and any pinned discovery snapshot remain live.

    ``HARD_RESET``
        Full-flow commands that must run on a freshly reconnected
        session: close the logical channel, clear ephemeral state,
        re-run ``_phase_connect`` + ``_phase_load_credentials``. Used
        for SCP11 handshake, SGP.32 eIM download, SGP.22 FLOW, and
        profile-state changes (enable/disable/delete) that trigger a
        card-side channel rebinding.
    """

    SHARED = "shared"
    SOFT_RESET = "soft"
    HARD_RESET = "hard"


@dataclass
class CommandSpec:
    name: str
    usage: str
    description: str
    handler: Callable[[str], bool]
    scaffold: bool
    section: str
    visible_in_help: bool
    trigger_notification_sync: bool
    session_policy: str = SessionPolicy.SHARED
    # The handler brings the card up itself, so the connect phase is not run
    # before it; a transport rebuild still is, under its session policy.
    runs_own_connect: bool = False
    # The command runs until stopped (a continuous watch): another process that wants the
    # reader meanwhile is refused at once instead of waiting for it
    # (yggdrasim_common.reader_locks).
    long_running: bool = False


@dataclass
class CardSnapshot:
    eid: str
    issuer_number: str
    issuer_name: str
    configured_raw: bytes
    configured_decoded: Dict[str, Any]
    profiles: List[ProfileRow]
    notification_count: int
    euicc_info2_summary: Dict[str, Any]
    eim_summary: Dict[str, Any]


@dataclass
class ConsoleStyle:
    header: str
    cyan: str
    green: str
    yellow: str
    red: str
    bold: str
    end: str


def _hex_to_ansi(hex_color: str) -> str:
    hex_value = hex_color.lstrip("#")
    red = int(hex_value[0:2], 16)
    green = int(hex_value[2:4], 16)
    blue = int(hex_value[4:6], 16)
    return f"\033[38;2;{red};{green};{blue}m"


class SCP11Console:
    """Interactive SCP11 command shell with persistent card session."""
    # How another process's refusal names this console's hold.
    READER_HOLDER_LABEL = "eSIM Management console"
    HELP_SECTION_UTILITIES = "utilities"
    HELP_SECTION_LPAD = "lpad"
    HELP_SECTION_IPAD = "ipad"
    HELP_SECTION_EXPERT = "expert"
    TAG_ENABLE_PROFILE = 0xBF31
    TAG_DISABLE_PROFILE = 0xBF32
    TAG_DELETE_PROFILE = 0xBF33
    TAG_REMOVE_NOTIFICATION = 0xBF30
    TAG_RESULT = 0x80
    TAG_CTX_0 = 0xA0
    TAG_AID = 0x4F
    TAG_ICCID = 0x5A
    # Set by :meth:`_fetch_profiles_raw` once the eUICC has answered a
    # ProfileInfoListRequest carrying ``PROFILE_INFO_TAG_LIST``. Until then no
    # response can be read as evidence about the tag-gated members.
    _profile_info_tag_list_honoured = False
    MODULE_STATE_NAME = "scp11_live_config"
    DEFAULT_AID_REGISTRY_PATH = (
        getattr(SCP03Config, "AID_FILE", "")
        or os.path.normpath(
            os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "Workspace", "SCP03", "aid.txt")
        )
    )
    HELP_USAGE_WIDTH = 31

    def __init__(self, client: Any):
        self.client = client
        self.cfg = client.cfg
        self.apdu_channel = client.apdu_channel
        self.orchestrator = client.orchestrator
        self.current_smdp_address = self.cfg.RSP_SERVER_URL
        self.current_es9_base_url = self.cfg.ES9_BASE_URL
        self.current_es9_verify_tls = self.cfg.ES9_VERIFY_TLS
        self.current_es9_ca_bundle_path = self.cfg.ES9_CA_BUNDLE_PATH
        self.current_eid = ""
        self._inventory = EidInventoryNamespace("scp11_live")
        self._apply_module_state_profile()
        self._es9_auto_derived = False
        self._style = self._build_style()
        self._commands: Dict[str, CommandSpec] = {}
        self._primary_commands: List[str] = []
        self._history_file = ""
        self._help_pane_locked = False
        self._help_pane_rows = 0
        self._terminal_rows = 0
        self._pane_two_col = False
        self._pane_left_width = 0
        self._pane_gutter = 0
        self._latest_snapshot: Optional[CardSnapshot] = None
        self._cached_poll_target_fqdns: List[str] = []
        self._notification_sync_attempted = False
        self._terminal_command_lines = 0
        # Tracks whether the most recent DOWNLOAD / EIM-DOWNLOAD flow
        # managed to reach any configured eIM server. ``None`` means the
        # flag is not applicable for the command that was just dispatched.
        # The post-command auto-clear gate in ``_execute_command`` keeps
        # on-card notifications intact when the value is ``False`` so we
        # never drop pending events that were never delivered upstream.
        self._last_eim_download_reached_server: Optional[bool] = None
        # ``_session_dirty`` drives the command-scoped reset policy: a
        # handler that touched the card (SOFT_RESET or HARD_RESET policy)
        # flips it True, and the next HARD_RESET command uses the flag
        # to decide whether a full reconnect is warranted before the
        # handler runs. Starts True so the very first command after
        # ``__init__`` always gets a clean session on the first call.
        # ``_initialize_session`` clears it once the initial connect has
        # completed successfully.
        self._session_dirty: bool = True
        self._aid_registry = self._load_aid_registry()
        self._register_commands()
        extend_target_with_plugins(self)
        self._setup_readline()

    def run(self) -> None:
        """Start the interactive operator REPL for this SCP11 session variant."""
        try:
            self._initialize_session()
            self._activate_locked_help_pane_if_supported()
            self._print_start_snapshot()
            if self._help_pane_locked is False:
                self._print_help()
        except Exception as error:
            self._deactivate_locked_help_pane()
            raise RuntimeError(f"SCP11 session initialization failed: {error}") from error

        try:
            while True:
                try:
                    raw_line = input(
                        f"\n{self._style.header}[eSIM Management] > {self._style.end}"
                    ).strip()
                except KeyboardInterrupt:
                    print("\n[*] Exiting SCP11 shell.")
                    break
                except EOFError:
                    print("\n[*] Exiting SCP11 shell.")
                    break

                keep_running = self._run_command_line(raw_line)
                if keep_running is False:
                    break
        finally:
            self._deactivate_locked_help_pane()

    def run_commands(self, cmd_line: str) -> bool:
        """Execute a semicolon-delimited list of operator commands non-interactively.

        Returns False when a command of the batch failed (a ``[-]`` line, a
        ``[!]`` line other than a warning, an exception), so the entry point
        can end with exit code 1.
        """
        try:
            self._initialize_session()
        except Exception as error:
            raise RuntimeError(f"SCP11 session initialization failed: {error}") from error
        outcome = BatchOutcome()
        try:
            for raw_command in self._split_batch_commands(cmd_line):
                with outcome.command(raw_command, **self._batch_judgement(raw_command)):
                    keep_running = self._run_command_line(raw_command, show_help_on_unknown=False)
                if keep_running is False:
                    break
        finally:
            self._deactivate_locked_help_pane()
        return outcome.ok

    def _batch_judgement(self, raw_command: str) -> dict[str, Any]:
        """How a batch judges one command.

        EIM-LISTEN has a verdict of its own: the [!] line of a refused caller
        does not fail the listener. A command registered as long-running (it
        runs until stopped) reports passing events with [!] and is judged by
        the stream rule the GUI uses.
        """
        words = str(raw_command or "").split()
        verb = words[0].upper() if words else ""
        if verb == "EIM-LISTEN":
            self._last_eim_listen_ok = None
            return {"verdict": lambda: getattr(self, "_last_eim_listen_ok", None)}
        spec = self._commands.get(verb) if isinstance(getattr(self, "_commands", None), dict) else None
        if spec is not None and bool(getattr(spec, "long_running", False)):
            return {"rule": RULE_STREAM}
        return {}

    @staticmethod
    def _split_batch_commands(cmd_line: str) -> list[str]:
        commands: list[str] = []
        for raw_command in str(cmd_line or "").split(";"):
            command_text = str(raw_command or "").strip()
            if len(command_text) == 0:
                continue
            commands.append(command_text)
        return commands

    def _run_command_line(self, raw_line: str, show_help_on_unknown: bool = True) -> bool:
        # Counted so a handler can tell a line typed at the shell (or given with
        # --cmd) from a command another caller dispatches: only the first may
        # name files for the host to open or write.
        self._terminal_command_lines += 1
        try:
            return run_with_command_log(
                raw_line,
                lambda line: self._dispatch_command_line(line, show_help_on_unknown),
                shell="eSIM Management",
                refused=True,
                debug=self._command_log_debug,
            )
        finally:
            self._terminal_command_lines -= 1

    @contextmanager
    def _command_log_debug(self) -> Iterator[None]:
        """Raw APDU logging for a ``--log`` command, the switch ``--debug`` flips."""
        previous = self._set_transport_debug(True)
        try:
            yield
        finally:
            self._restore_transport_debug(previous)

    def _dispatch_command_line(self, raw_line: str, show_help_on_unknown: bool = True) -> bool:
        if len(str(raw_line or "").strip()) == 0:
            return True
        command, argument = self._split_command(raw_line)
        command_upper = command.upper()
        if command_upper not in self._commands and self._is_bare_activation_code(command):
            # A line that starts with an Activation Code is DOWNLOAD-PROFILE
            # <code>. The shape is the trigger (no verb holds a '$'), so a
            # mistyped verb never becomes a download. The original case is
            # kept: a MatchingID is case-sensitive.
            print(f"{self._style.cyan}[*] Activation code: running DOWNLOAD-PROFILE.{self._style.end}")
            try:
                return self._execute_command("DOWNLOAD-PROFILE", str(raw_line).strip())
            except _COMMAND_RUNTIME_ERRORS as error:
                self._report_command_failure("DOWNLOAD-PROFILE", error)
                return True
        if command_upper not in self._commands:
            print(f"[!] Unknown command: {command}")
            if show_help_on_unknown:
                if self._help_pane_locked:
                    print("[*] Help pane is pinned in the top half.")
                    self._refresh_locked_help_pane()
                else:
                    self._print_help()
            return True
        try:
            return self._execute_command(command_upper, argument)
        except _COMMAND_RUNTIME_ERRORS as error:
            self._report_command_failure(command_upper, error)
            return True

    def _is_bare_activation_code(self, word: str) -> bool:
        """True when ``word`` reads as an Activation Code and DOWNLOAD-PROFILE exists here."""
        if "DOWNLOAD-PROFILE" not in self._commands:
            return False
        return self._parse_activation_code(str(word or "")) is not None

    @staticmethod
    def _report_command_failure(command_upper: str, error: BaseException) -> None:
        """Print a command's runtime failure; the shell itself stays up.

        The traceback is kept for the global debug flag, so an operator sees
        one line and a developer still gets the stack.
        """
        if isinstance(error, CardTransportUnavailable):
            print(f"[!] {command_upper}: {error}")
        else:
            print(f"[!] {command_upper}: {error.__class__.__name__}: {error}")
        if is_global_debug_enabled():
            traceback.print_exc()

    def _execute_command(self, command_upper: str, argument: str) -> bool:
        spec = self._commands[command_upper]
        if log_flag_present(argument):
            # The terminal path strips --log before this point; any other caller
            # (the GUI's action dispatch) would have it write a file on the
            # server host.
            print(f"[!] {command_upper}: --log is read from a terminal command line only.")
            return True
        self._notification_sync_attempted = False
        self._last_eim_download_reached_server = None
        # Handled here rather than per handler: an unparsed --debug used to
        # reach the handler as a positional (DOWNLOAD sent it upstream as a
        # matchingId). The transport rebuild in _enter_command_session
        # carries the raw-APDU setting over to the new channel.
        argument, command_debug = self._extract_command_debug_flag(argument)
        try:
            reader_hold = self._hold_reader_for_command(spec)
        except ReaderBusyError as busy:
            print(f"[!] {command_upper} not started: {busy}.")
            return True
        try:
            return self._run_command_body(spec, command_upper, argument, command_debug)
        finally:
            if reader_hold is not None:
                reader_hold.release()

    def _run_command_body(self, spec: CommandSpec, command_upper: str, argument: str, command_debug: bool) -> bool:
        previous_global_debug: Optional[str] = None
        previous_transport_debug: Optional[bool] = None
        if command_debug:
            previous_global_debug = os.environ.get(GLOBAL_DEBUG_ENV)
            set_global_debug(True, persist=False)
            previous_transport_debug = self._set_transport_debug(True)
        try:
            self._enter_command_session(spec, command_upper)
            keep_running = spec.handler(argument)
            if keep_running is False:
                return keep_running
            if spec.trigger_notification_sync and self._notification_sync_attempted is False:
                self._sync_notifications_after_success(b"")
            if spec.trigger_notification_sync and command_upper != "CLEAR-NOTIFICATIONS":
                if self._should_skip_post_command_auto_clear(command_upper):
                    # Leave pending notifications intact: the eIM sweep never
                    # reached any server so nothing was acknowledged upstream.
                    pass
                else:
                    self._clear_notifications_internal(quiet=True)
            return keep_running
        finally:
            if command_debug:
                self._restore_transport_debug(previous_transport_debug)
                self._restore_global_debug(previous_global_debug)
            self._leave_command_session(spec, command_upper)

    def _extract_command_debug_flag(self, argument: str) -> Tuple[str, bool]:
        """Split ``--debug`` / ``-d`` out of a command argument."""
        text = str(argument or "").strip()
        if len(text) == 0:
            return "", False
        try:
            tokens = shlex.split(text)
        except ValueError:
            return text, False
        kept: List[str] = []
        debug = False
        for token in tokens:
            if str(token).strip().lower() in ("--debug", "-d"):
                debug = True
                continue
            kept.append(token)
        if debug is False:
            # Leave the original text untouched so no quoting survives a
            # shlex round-trip on the common no-flag path.
            return text, False
        return " ".join(kept), True

    def _set_transport_debug(self, enabled: bool) -> Optional[bool]:
        setter = getattr(self.apdu_channel, "set_raw_apdu_logging", None)
        if callable(setter) is False:
            return None
        previous: Optional[bool] = None
        getter = getattr(self.apdu_channel, "get_raw_apdu_logging", None)
        if callable(getter):
            try:
                previous = bool(getter())
            except Exception:
                previous = None
        try:
            setter(bool(enabled))
        except Exception:
            return previous
        return previous

    def _restore_transport_debug(self, previous: Optional[bool]) -> None:
        if previous is None:
            return
        setter = getattr(self.apdu_channel, "set_raw_apdu_logging", None)
        if callable(setter) is False:
            return
        try:
            setter(bool(previous))
        except Exception:
            return

    def _restore_global_debug(self, previous: Optional[str]) -> None:
        if previous is None:
            os.environ.pop(GLOBAL_DEBUG_ENV, None)
            return
        os.environ[GLOBAL_DEBUG_ENV] = previous

    def _enter_command_session(self, spec: CommandSpec, command_upper: str) -> None:
        """Apply the command's session reset policy before handler dispatch.

        SHARED commands are left untouched. SOFT_RESET commands clear
        only per-flow state while preserving the active transport.
        HARD_RESET commands reconnect only when a prior handler has
        marked the session dirty. Clients that expose an APDU transport
        builder get an additional per-command transport rebind so CLI
        and GUI sessions do not share a stale PC/SC handle.
        """
        policy = getattr(spec, "session_policy", SessionPolicy.SHARED)
        if policy == SessionPolicy.SHARED:
            return
        if self._can_rebuild_command_transport():
            self._reset_card_transport_for_command(reason=spec.name)
            runs_own_connect = bool(getattr(spec, "runs_own_connect", False))
            if runs_own_connect is False and self._command_runs_own_connect(command_upper) is False:
                self._connect_card_for_command(reason=spec.name)
            self._session_dirty = False
            return
        if policy == SessionPolicy.SOFT_RESET:
            self._reset_orchestrator_ephemeral_state()
            return
        if policy == SessionPolicy.HARD_RESET and self._session_dirty:
            self._reset_card_session_hard(reason=spec.name)

    def _can_rebuild_command_transport(self) -> bool:
        return callable(getattr(self.client, "_build_apdu_channel", None))

    def _hold_reader_for_command(self, spec: CommandSpec) -> Optional[reader_locks.ReaderHold]:
        """Hold the console's reader against other processes for one card command.

        A card command rebuilds the transport, which resets the card, and
        releases it at the end, which powers the card down; the GUI, the HIL
        bridge or an MCP card session on the same reader would lose its card
        under either. The hold spans the whole command, the transport resets
        inside it included (yggdrasim_common.reader_locks). Raises
        ReaderBusyError when another process keeps the reader.
        """
        if getattr(spec, "session_policy", SessionPolicy.SHARED) == SessionPolicy.SHARED:
            return None
        if self._can_rebuild_command_transport() is False:
            return None
        reader = self._local_reader_name()
        if len(reader) == 0:
            return None
        verb = spec.name

        def _say_waiting(other: Optional[reader_locks.HolderRecord]) -> None:
            named = other.describe() if other is not None else "another process"
            print(f"[*] {verb}: waiting for the reader, held by {named}.")

        return reader_locks.acquire(
            reader,
            f"{verb} in the {self.READER_HOLDER_LABEL}",
            long_running=bool(getattr(spec, "long_running", False)),
            on_wait=_say_waiting,
        )

    def _local_reader_name(self) -> str:
        """The PC/SC name of the reader the next transport opens; "" for none.

        The simulated card, a plugin's card backend and a Remote Lab reader are no local reader.
        """
        from yggdrasim_common.card_backend import is_virtual_card_backend

        if is_virtual_card_backend():
            return ""
        cfg = getattr(getattr(self, "client", None), "cfg", None)
        if cfg is None or len(str(getattr(cfg, "READER_NAME", "") or "").strip()) > 0:
            return ""
        try:
            index = int(getattr(cfg, "READER_INDEX", 0))
        except (TypeError, ValueError):
            return ""
        try:
            from smartcard.System import readers as list_pcsc_readers

            found = list(list_pcsc_readers() or [])
        except Exception:  # noqa: BLE001 -- the transport build reports a PC/SC fault itself
            return ""
        if index < 0 or index >= len(found):
            return ""
        return str(found[index])

    @staticmethod
    def _command_runs_own_connect(command_name: str) -> bool:
        return command_name in {
            "SCAN",
            "RESET",
            "VERIFY-SCP11",
            "FLOW",
            "DOWNLOAD-PROFILE",
            "EIM-AUTHENTICATE",
            "DOWNLOAD",
        }

    def _connect_card_for_command(self, reason: str) -> None:
        del reason
        orchestrator = getattr(self, "orchestrator", None)
        phase_connect = getattr(orchestrator, "_phase_connect", None) if orchestrator is not None else None
        if callable(phase_connect):
            phase_connect()
            return

    def _leave_command_session(self, spec: CommandSpec, command_upper: str) -> None:
        """Mark card-touching command sessions dirty after handler dispatch."""
        del command_upper
        policy = getattr(spec, "session_policy", SessionPolicy.SHARED)
        if policy == SessionPolicy.SHARED:
            return
        if self._can_rebuild_command_transport():
            self._disconnect_card_transport_after_command(reason=spec.name)
        self._session_dirty = True

    def _disconnect_card_transport_after_command(self, reason: str) -> None:
        had_handle = self._transport_reports_connected()
        disconnect = getattr(self.apdu_channel, "disconnect", None)
        if callable(disconnect):
            try:
                disconnect()
            except Exception as error:
                print(f"[*] {reason}: APDU transport release skipped ({error}).")
                return
        orchestrator = getattr(self, "orchestrator", None)
        if orchestrator is not None:
            orchestrator._es10b_logical_channel = 0
            if hasattr(orchestrator, "_phase_connect_complete"):
                orchestrator._phase_connect_complete = False
            orchestrator._use_stk_mode_for_es10b_store_data = False
        if had_handle:
            print(f"[*] {reason}: released card transport after command flow.")

    def _transport_reports_connected(self) -> bool:
        """False only when the channel itself says its handle is gone."""
        is_connected = getattr(self.apdu_channel, "is_connected", None)
        if not callable(is_connected):
            return True
        try:
            return bool(is_connected())
        except Exception:
            return True

    def _reset_orchestrator_ephemeral_state(self) -> None:
        """Zero per-flow crypto + STK history fields on ``orchestrator.state``.

        Safe to call against partially-constructed stubs used in unit
        tests: missing attributes are silently ignored. Persistent
        discovery / terminal-profile fields (``current_euicc_ci_pkid``,
        ``stk_event_list``, ``stk_poll_interval_seconds``,
        ``stk_location_information``, ``stk_imei``) are intentionally
        preserved so the next command reuses the card's advertised
        terminal identity rather than re-negotiating it.
        """
        orchestrator = getattr(self, "orchestrator", None)
        if orchestrator is None:
            return
        state = getattr(orchestrator, "state", None)
        if state is None:
            return

        ephemeral_bytes = (
            "transaction_id",
            "provider_smdp_certificate",
            "server_challenge",
            "euicc_signed1",
            "euicc_signature1",
            "euicc_signed2",
            "bpp_bytes",
            "load_bpp_response",
            "load_bpp_aid",
            "load_bpp_sima_response",
            "eim_package_response",
            "card_challenge",
            "stk_last_proactive_command",
            "stk_pending_channel_data",
        )
        ephemeral_strings = (
            "provider_transaction_id",
            "relay_session_id",
            "authenticate_server_response_b64",
            "prepare_download_response_b64",
            "bpp_b64",
        )
        ephemeral_list_fields = (
            "stk_command_history",
            "stk_status_history",
            "stk_flow_events",
            "stk_timer_history",
            "stk_generic_ack_history",
            "stk_trigger_history",
            "stk_dns_history",
            "stk_tls_history",
            "stk_alert_history",
            "stk_open_channel_history",
            "stk_open_channel_failure_history",
            "stk_pending_channel_queue",
        )

        for field_name in ephemeral_bytes:
            if hasattr(state, field_name):
                setattr(state, field_name, b"")
        for field_name in ephemeral_strings:
            if hasattr(state, field_name):
                setattr(state, field_name, "")
        for field_name in ephemeral_list_fields:
            if hasattr(state, field_name):
                setattr(state, field_name, [])
        if hasattr(state, "stk_last_channel_data_sent"):
            state.stk_last_channel_data_sent = 0

        if hasattr(orchestrator, "_last_eim_poll_reached_server"):
            orchestrator._last_eim_poll_reached_server = False

    def _reset_card_session_hard(self, reason: str) -> None:
        """Close logical channel, clear ephemeral state, and reconnect.

        Failure paths are intentionally quiet: missing orchestrator
        hooks (as in unit-test stubs) are skipped rather than raised so
        the policy layer remains safe to insert between every command.
        When the full re-init succeeds the session-dirty flag is
        cleared so a subsequent SHARED or SOFT command does not trigger
        another HARD reset in the same breath.
        """
        self._reset_orchestrator_ephemeral_state()

        orchestrator = getattr(self, "orchestrator", None)
        if orchestrator is not None:
            close_method = getattr(orchestrator, "_close_es10b_logical_channel", None)
            if callable(close_method):
                try:
                    close_method(f"SESSION-RESET:{reason}")
                except Exception:
                    pass

        self._latest_snapshot = None
        self._invalidate_poll_target_cache()

        phase_connect = getattr(orchestrator, "_phase_connect", None) if orchestrator is not None else None
        phase_load = getattr(orchestrator, "_phase_load_credentials", None) if orchestrator is not None else None
        if callable(phase_connect) and callable(phase_load):
            try:
                phase_connect()
                phase_load()
            except Exception:
                # The next HARD_RESET attempt will retry. Leave the
                # dirty flag set so a subsequent SHARED read does not
                # mask a broken transport.
                return
        self._session_dirty = False

    def _reset_card_transport_for_command(self, reason: str) -> None:
        self._reset_orchestrator_ephemeral_state()
        self._latest_snapshot = None
        self._invalidate_poll_target_cache()
        raw_apdu_logging_enabled = False
        get_raw_logging = getattr(self.apdu_channel, "get_raw_apdu_logging", None)
        if callable(get_raw_logging):
            try:
                raw_apdu_logging_enabled = bool(get_raw_logging())
            except Exception:
                raw_apdu_logging_enabled = False

        old_disconnect = getattr(self.apdu_channel, "disconnect", None)
        if callable(old_disconnect):
            try:
                old_disconnect()
            except Exception as error:
                print(f"[*] {reason}: previous APDU transport release skipped ({error}).")

        build = getattr(self.client, "_build_apdu_channel", None)
        if callable(build):
            try:
                new_channel = build(self.client.cfg)
            except Exception as error:
                # The previous handle is already released above. Staying
                # quiet here let the command's first APDU fail with a bare
                # "channel is disconnected" instead of the PC/SC error
                # behind it; the next command retries the build.
                self._reset_orchestrator_after_transport_rebind()
                raise CardTransportUnavailable(
                    f"card transport rebuild failed ({error}); command not started."
                ) from error
            else:
                set_raw_logging = getattr(new_channel, "set_raw_apdu_logging", None)
                if callable(set_raw_logging):
                    try:
                        set_raw_logging(raw_apdu_logging_enabled)
                    except Exception:
                        pass
                self.apdu_channel = new_channel
                self.client.apdu_channel = new_channel
                orchestrator = getattr(self, "orchestrator", None)
                if orchestrator is not None:
                    orchestrator.apdu_channel = new_channel

        self._reset_orchestrator_after_transport_rebind()
        print(f"[*] {reason}: rebuilt card transport before command flow.")

    def _reset_orchestrator_after_transport_rebind(self) -> None:
        orchestrator = getattr(self, "orchestrator", None)
        if orchestrator is not None:
            orchestrator._es10b_logical_channel = 0
            orchestrator._phase_connect_complete = False
            orchestrator._use_stk_mode_for_es10b_store_data = False
            orchestrator._last_eim_poll_reached_server = False

    def _should_skip_post_command_auto_clear(self, command_upper: str) -> bool:
        # SGP.22 §5.6.4: the LPA must forward operational notifications
        # to the recipient SM-DP+ before deleting them from the eUICC
        # queue. When _sync_pending_notifications could not complete the
        # listNotifications round-trip (channel binding lost after a
        # profile state change, transport jam, etc.), skipping the
        # auto-clear preserves the queue for a later sweep instead of
        # silently dropping unforwarded notifications.
        if self._notification_sync_attempted:
            # Notification sync was already handled during the command
            # flow (e.g. run_eim_poll syncs before closing the logical
            # channel). Running a second clear after the channel is
            # closed causes unnecessary STK-mode recovery churn.
            return True
        if self._notification_sync_failed_on_last_command():
            return True
        if command_upper not in ("DOWNLOAD", "EIM-DOWNLOAD"):
            return False
        reached = self._last_eim_download_reached_server
        if reached is False:
            return True
        return False

    def _notification_sync_failed_on_last_command(self) -> bool:
        orchestrator = getattr(self, "orchestrator", None)
        if orchestrator is None:
            return True
        outcome = getattr(orchestrator, "_last_notification_sync_succeeded", None)
        if outcome is not True:
            return True
        return False

    def _activate_locked_help_pane_if_supported(self) -> None:
        if self._locked_help_pane_requested() is False:
            return
        if sys.stdout.isatty() is False:
            return

        term_name = os.environ.get("TERM", "")
        if len(term_name.strip()) == 0:
            return
        if term_name.lower() == "dumb":
            return

        size = shutil.get_terminal_size(fallback=(120, 40))
        rows = size.lines
        if rows < 24:
            return

        self._help_pane_locked = True
        self._terminal_rows = rows
        self._help_pane_rows = rows // 2
        if self._help_pane_rows < 10:
            self._help_pane_rows = 10

        sys.stdout.write("\033[2J\033[H")
        sys.stdout.flush()
        self._refresh_locked_help_pane()
        self._set_lower_scroll_region()

    def _locked_help_pane_requested(self) -> bool:
        raw_value = os.environ.get("SCP11_PINNED_HELP", "")
        normalized = raw_value.strip().lower()
        if normalized in ["1", "true", "yes", "on"]:
            return True
        return False

    def _deactivate_locked_help_pane(self) -> None:
        if self._help_pane_locked is False:
            return
        sys.stdout.write("\033[r")
        sys.stdout.flush()
        self._help_pane_locked = False

    def _set_lower_scroll_region(self) -> None:
        if self._help_pane_locked is False:
            return
        lower_start = self._help_pane_rows + 1
        sys.stdout.write(f"\033[{lower_start};{self._terminal_rows}r")
        sys.stdout.write(f"\033[{lower_start};1H")
        sys.stdout.flush()

    def _refresh_locked_help_pane(self) -> None:
        if self._help_pane_locked is False:
            return

        size = shutil.get_terminal_size(fallback=(120, 40))
        self._terminal_rows = size.lines
        self._help_pane_rows = self._terminal_rows // 2
        if self._help_pane_rows < 10:
            self._help_pane_rows = 10

        width = size.columns
        lines = self._build_locked_help_lines(width=width, max_lines=self._help_pane_rows)

        sys.stdout.write("\0337")
        sys.stdout.write("\033[r")
        for index in range(self._help_pane_rows):
            row = index + 1
            text = ""
            if index < len(lines):
                text = lines[index]
            clipped = text[:width]
            padded = clipped.ljust(width)
            rendered = self._colorize_pinned_line(padded)
            sys.stdout.write(f"\033[{row};1H{rendered}")
        self._set_lower_scroll_region()
        sys.stdout.write("\0338")
        sys.stdout.flush()

    def _build_locked_help_lines(self, width: int, max_lines: int) -> List[str]:
        left_lines: List[str] = []
        left_lines.append("SCP11 Command Pane")
        left_lines.append("-" * 74)
        sections = self._help_sections(include_expert=False)
        for index, (title, section) in enumerate(sections):
            rows = self._get_help_rows(section, include_expert=False)
            if len(rows) == 0:
                continue
            left_lines.append(f"{title}:")
            for usage, description in rows:
                left_lines.append(f"  {usage:<{self.HELP_USAGE_WIDTH}} {description}")
            if index != len(sections) - 1:
                left_lines.append("")

        if width < 120:
            self._pane_two_col = False
            self._pane_left_width = 0
            self._pane_gutter = 0
            if len(left_lines) > max_lines:
                clipped: List[str] = left_lines[: max_lines - 1]
                clipped.append("  ... use HELP to refresh this pane")
                return clipped
            return left_lines

        gutter = 2
        left_width = width // 2
        if left_width < 64:
            left_width = 64
        right_width = width - left_width - gutter
        if right_width < 28:
            right_width = 28
            left_width = width - right_width - gutter
        self._pane_two_col = True
        self._pane_left_width = left_width
        self._pane_gutter = gutter

        right_lines = self._build_snapshot_pane_lines(right_width)
        if len(left_lines) > max_lines:
            left_lines = left_lines[: max_lines - 1] + ["  ... use HELP to refresh this pane"]
        if len(right_lines) > max_lines:
            right_lines = right_lines[: max_lines - 1] + ["... run SCAN to refresh"]

        merged: List[str] = []
        for index in range(max_lines):
            left = ""
            right = ""
            if index < len(left_lines):
                left = left_lines[index][:left_width].ljust(left_width)
            else:
                left = " " * left_width
            if index < len(right_lines):
                right = right_lines[index][:right_width]
            merged.append(f"{left}{' ' * gutter}{right}")
        return merged

    def _colorize_pinned_line(self, line: str) -> str:
        if self._style.end == "":
            return line

        if self._pane_two_col is False:
            return self._colorize_left_pane_text(line)

        left = line[: self._pane_left_width]
        middle = line[self._pane_left_width : self._pane_left_width + self._pane_gutter]
        right = line[self._pane_left_width + self._pane_gutter :]
        colored_left = self._colorize_left_pane_text(left)
        colored_right = self._colorize_right_pane_text(right)
        return f"{colored_left}{middle}{colored_right}"

    def _colorize_left_pane_text(self, text: str) -> str:
        stripped = text.strip()
        if len(stripped) == 0:
            return text

        if stripped.startswith("SCP11 Command Pane"):
            return f"{self._style.bold}{self._style.header}{text}{self._style.end}"
        if stripped in [
            "Relay Utilities:",
            "LPAd:",
            "IPAd:",
            "Expert / Compatibility:",
        ]:
            return f"{self._style.bold}{self._style.cyan}{text}{self._style.end}"
        if stripped.startswith("---"):
            return f"{self._style.header}{text}{self._style.end}"

        if text.startswith("  "):
            min_len = 2 + self.HELP_USAGE_WIDTH
            if len(text) >= min_len:
                usage = text[2 : 2 + self.HELP_USAGE_WIDTH]
                description = text[2 + self.HELP_USAGE_WIDTH :]
                return (
                    f"  {self._style.green}{usage}{self._style.end}"
                    f"{self._style.cyan}{description}{self._style.end}"
                )
            return f"{self._style.cyan}{text}{self._style.end}"

        return text

    def _colorize_right_pane_text(self, text: str) -> str:
        stripped = text.strip()
        if len(stripped) == 0:
            return text

        if stripped.startswith("Session Snapshot") or stripped.startswith("Profiles on Card:"):
            return f"{self._style.bold}{self._style.header}{text}{self._style.end}"
        if stripped.startswith("---"):
            return f"{self._style.header}{text}{self._style.end}"
        if stripped.startswith("ENABLED"):
            return f"{self._style.green}{text}{self._style.end}"
        if stripped.startswith("DISABLED"):
            return f"{self._style.red}{text}{self._style.end}"

        if ":" in text:
            lead_len = len(text) - len(text.lstrip(" "))
            lead = text[:lead_len]
            content = text[lead_len:]
            key, value = content.split(":", 1)
            return (
                f"{lead}{self._style.yellow}{key}:{self._style.end}"
                f"{self._style.cyan}{value}{self._style.end}"
            )
        return f"{self._style.cyan}{text}{self._style.end}"

    def _format_profile_state(self, state: str, width: int = 0) -> str:
        normalized = state.strip().upper()
        padded = normalized
        if width > 0:
            padded = f"{normalized:<{width}}"
        if normalized == "ENABLED":
            return f"{self._style.green}{padded}{self._style.end}"
        if normalized == "DISABLED":
            return f"{self._style.red}{padded}{self._style.end}"
        return padded

    def _build_snapshot_pane_lines(self, width: int) -> List[str]:
        lines: List[str] = []
        lines.append("Session Snapshot")
        lines.append("-" * min(width, 38))

        snapshot = self._latest_snapshot
        if snapshot is None:
            lines.append("(snapshot not loaded)")
            return lines

        default_smdp = snapshot.configured_decoded.get("default_smdp", "")
        root_smds_primary = snapshot.configured_decoded.get("root_smds_primary", "")
        root_smds_additional = snapshot.configured_decoded.get("root_smds_additional", [])

        if len(default_smdp) == 0:
            default_smdp = "(not present)"
        if len(root_smds_primary) == 0:
            root_smds_primary = "(not present)"
        additional_smds = "(none)"
        if len(root_smds_additional) > 0:
            additional_smds = ", ".join(root_smds_additional)

        eid_value = snapshot.eid
        if len(eid_value) == 0:
            eid_value = "(unavailable)"
        issuer_value = format_ecasd_issuer_display(snapshot.issuer_name, snapshot.issuer_number)
        key_width = 19
        lines.append(f"{'EID':<{key_width}}: {eid_value}")
        lines.append(f"{'Issuer (eCASD)':<{key_width}}: {issuer_value}")
        lines.append(f"{'Card Default SM-DP+':<{key_width}}: {default_smdp}")
        lines.append(f"{'Root SM-DS':<{key_width}}: {root_smds_primary}")
        lines.append(f"{'Additional SM-DS':<{key_width}}: {additional_smds}")
        lines.append(f"{'Queued Notifications':<{key_width}}: {snapshot.notification_count}")
        profile_version = snapshot.euicc_info2_summary.get("profile_version", "")
        supported_version = snapshot.euicc_info2_summary.get("supported_version", "")
        firmware_version = snapshot.euicc_info2_summary.get("firmware_version", "")
        eim_fqdn, eim_id = self._resolve_primary_eim_identity(snapshot.eim_summary)
        eim_entries = snapshot.eim_summary.get("entries", [])
        if len(profile_version) > 0:
            lines.append(f"{'Profile Version':<{key_width}}: {profile_version}")
        if len(supported_version) > 0:
            lines.append(f"{'Ver Supported':<{key_width}}: {supported_version}")
        if len(firmware_version) > 0:
            lines.append(f"{'Firmware Ver':<{key_width}}: {firmware_version}")
        if snapshot.euicc_info2_summary.get("iot_specific_info", False):
            # SGP.32 §6.3.1 IoTSpecificInfo: both flags are NULL-if-present, and
            # fallbackSupported gates ES10b.ExecuteFallbackMechanism entirely.
            capabilities = [
                f"fallback={'yes' if snapshot.euicc_info2_summary.get('fallback_supported') else 'no'}",
                f"eCall={'yes' if snapshot.euicc_info2_summary.get('ecall_supported') else 'no'}",
            ]
            lines.append(f"{'SGP.32 Support':<{key_width}}: {', '.join(capabilities)}")
        if isinstance(eim_entries, list) and len(eim_entries) > 0:
            lines.append(f"{'eIM Entries':<{key_width}}: {len(eim_entries)}")
            for index, entry in enumerate(eim_entries, start=1):
                fqdn = str(entry.get("eim_fqdn", "")).strip() if isinstance(entry, dict) else ""
                eim_id = str(entry.get("eim_id", "")).strip() if isinstance(entry, dict) else ""
                eim_id_type = str(entry.get("eim_id_type", "")).strip() if isinstance(entry, dict) else ""
                lines.append(f"{'':<{key_width}}  eIM Entry {index}")
                if len(fqdn) > 0:
                    lines.append(f"{'':<{key_width}}    FQDN : {fqdn}")
                if len(eim_id) > 0:
                    lines.append(f"{'':<{key_width}}    OID : {eim_id}")
                if len(eim_id_type) > 0:
                    lines.append(f"{'':<{key_width}}    Type : {eim_id_type}")
        else:
            if len(eim_fqdn) > 0:
                lines.append(f"{'eIM FQDN':<{key_width}}: {eim_fqdn}")
            if len(eim_id) > 0:
                lines.append(f"{'eIM ID':<{key_width}}: {eim_id}")
        lines.append("")
        lines.append("Profiles on Card:")
        lines.append("State    Class ICCID                Nickname")
        lines.append("-" * min(width, 48))

        if len(snapshot.profiles) == 0:
            lines.append("(none decoded)")
            return lines

        max_profile_rows = 6
        profile_count = len(snapshot.profiles)
        shown = snapshot.profiles[:max_profile_rows]
        for row in shown:
            nickname_width = width - 37
            if nickname_width < 8:
                nickname_width = 8
            lines.append(
                f"{row.state:<8} {row.profile_class:<5} {row.iccid:<20} {row.nickname[:nickname_width]:<{nickname_width}}"
            )
            aid_alias = self._resolve_display_alias_for_aid(row.aid)
            if aid_alias is None:
                lines.append(f"  AID: {row.aid[: max(0, width - 7)]}")
            else:
                aid_text = f"{row.aid} ({aid_alias})"
                lines.append(f"  AID: {aid_text[: max(0, width - 7)]}")
        if profile_count > max_profile_rows:
            lines.append(f"... {profile_count - max_profile_rows} more profiles")
        return lines

    def _initialize_session(self) -> None:
        self._session_dirty = True
        if self.orchestrator is not None:
            self.orchestrator._phase_connect_complete = False
            self.orchestrator._es10b_logical_channel = 0
            self.orchestrator._use_stk_mode_for_es10b_store_data = False
        print(f"{self._style.green}[+] Relay shell ready.{self._style.end}")

    def _hil_bridge_warning_text(self) -> str:
        return hil_bridge_warning_text()

    def _print_start_snapshot(self, announce_when_pinned: bool = False) -> None:
        snapshot, init_trace = self._run_with_stdout_captured(self._collect_start_snapshot)
        self._latest_snapshot = snapshot
        self._cache_poll_target_fqdns_from_eim_summary(snapshot.eim_summary)
        self._print_init_banner_trace(init_trace)
        self._session_dirty = True

        if self._help_pane_locked:
            self._refresh_locked_help_pane()
            if announce_when_pinned:
                print("[*] Snapshot refreshed in pinned pane.")
            return

        print(f"\n{self._style.header}{'=' * 74}{self._style.end}")
        print(f"{self._style.bold}SCP11 Session Ready{self._style.end}")
        print(f"{self._style.header}{'=' * 74}{self._style.end}")
        print(
            f"EID:                "
            f"{self._style.cyan}{snapshot.eid if len(snapshot.eid) > 0 else '(unavailable)'}{self._style.end}"
        )
        print(
            f"Issuer (eCASD):     "
            f"{self._style.cyan}"
            f"{format_ecasd_issuer_display(snapshot.issuer_name, snapshot.issuer_number)}"
            f"{self._style.end}"
        )

        default_smdp = snapshot.configured_decoded.get("default_smdp", "")
        root_smds_primary = snapshot.configured_decoded.get("root_smds_primary", "")
        root_smds_additional = snapshot.configured_decoded.get("root_smds_additional", [])

        if len(default_smdp) == 0:
            default_smdp = "(not present)"
        if len(root_smds_primary) == 0:
            root_smds_primary = "(not present)"
        if len(root_smds_additional) == 0:
            additional_smds = "(none)"
        else:
            additional_smds = ", ".join(root_smds_additional)

        print(f"Card Default SM-DP+: {self._style.cyan}{default_smdp}{self._style.end}")
        print(f"Root SM-DS:          {self._style.cyan}{root_smds_primary}{self._style.end}")
        print(f"Additional SM-DS:    {self._style.cyan}{additional_smds}{self._style.end}")
        print(f"Queued Notifications:{self._style.cyan} {snapshot.notification_count}{self._style.end}")
        profile_version = snapshot.euicc_info2_summary.get("profile_version", "")
        supported_version = snapshot.euicc_info2_summary.get("supported_version", "")
        firmware_version = snapshot.euicc_info2_summary.get("firmware_version", "")
        eim_fqdn, eim_id = self._resolve_primary_eim_identity(snapshot.eim_summary)
        eim_entries = snapshot.eim_summary.get("entries", [])
        if len(profile_version) > 0:
            print(f"Profile Version:    {self._style.cyan}{profile_version}{self._style.end}")
        if len(supported_version) > 0:
            print(f"Ver Supported:      {self._style.cyan}{supported_version}{self._style.end}")
        if len(firmware_version) > 0:
            print(f"Firmware Ver:       {self._style.cyan}{firmware_version}{self._style.end}")
        if snapshot.euicc_info2_summary.get("iot_specific_info", False):
            # SGP.32 §6.3.1 IoTSpecificInfo: both flags are NULL-if-present, and
            # fallbackSupported gates ES10b.ExecuteFallbackMechanism entirely.
            capabilities = ", ".join(
                [
                    f"fallback={'yes' if snapshot.euicc_info2_summary.get('fallback_supported') else 'no'}",
                    f"eCall={'yes' if snapshot.euicc_info2_summary.get('ecall_supported') else 'no'}",
                ]
            )
            print(f"SGP.32 Support:     {self._style.cyan}{capabilities}{self._style.end}")
        if isinstance(eim_entries, list) and len(eim_entries) > 0:
            print(f"eIM Entries:        {self._style.cyan}{len(eim_entries)}{self._style.end}")
            for index, entry in enumerate(eim_entries, start=1):
                fqdn = str(entry.get("eim_fqdn", "")).strip() if isinstance(entry, dict) else ""
                eim_id = str(entry.get("eim_id", "")).strip() if isinstance(entry, dict) else ""
                eim_id_type = str(entry.get("eim_id_type", "")).strip() if isinstance(entry, dict) else ""
                print(f"  eIM Entry {self._style.cyan}{index}{self._style.end}")
                if len(fqdn) > 0:
                    print(f"    FQDN : {self._style.cyan}{fqdn}{self._style.end}")
                if len(eim_id) > 0:
                    print(f"    OID : {self._style.cyan}{eim_id}{self._style.end}")
                if len(eim_id_type) > 0:
                    print(f"    Type : {self._style.cyan}{eim_id_type}{self._style.end}")
        else:
            if len(eim_fqdn) > 0:
                print(f"eIM FQDN:           {self._style.cyan}{eim_fqdn}{self._style.end}")
            if len(eim_id) > 0:
                print(f"eIM ID:             {self._style.cyan}{eim_id}{self._style.end}")
        self._print_profiles_table(snapshot.profiles, title="Profiles on Card")
        warning_text = self._hil_bridge_warning_text()
        if len(warning_text) > 0:
            print(f"{self._style.yellow}[!] {warning_text}{self._style.end}")

    def _collect_start_snapshot(self) -> CardSnapshot:
        self._prepare_start_snapshot_basic_channel()
        previous_force_basic = bool(getattr(self, "_force_basic_es10b_store_data", False))
        self._force_basic_es10b_store_data = True
        try:
            return self._collect_snapshot()
        finally:
            self._force_basic_es10b_store_data = previous_force_basic
            orchestrator = getattr(self, "orchestrator", None)
            if orchestrator is not None:
                orchestrator._es10b_logical_channel = 0
                orchestrator._phase_connect_complete = False
                orchestrator._use_stk_mode_for_es10b_store_data = False
            self._release_start_snapshot_transport()

    def _release_start_snapshot_transport(self) -> None:
        raw_apdu_logging_enabled = False
        get_raw_logging = getattr(self.apdu_channel, "get_raw_apdu_logging", None)
        if callable(get_raw_logging):
            try:
                raw_apdu_logging_enabled = bool(get_raw_logging())
            except Exception:
                raw_apdu_logging_enabled = False

        disconnect = getattr(self.apdu_channel, "disconnect", None)
        if callable(disconnect):
            try:
                disconnect()
            except Exception as error:
                print(f"[*] Init banner: APDU transport release skipped ({error}).")
                return

        orchestrator = getattr(self, "orchestrator", None)
        if orchestrator is not None:
            orchestrator._es10b_logical_channel = 0
            orchestrator._phase_connect_complete = False
            orchestrator._use_stk_mode_for_es10b_store_data = False
        del raw_apdu_logging_enabled
        print("[*] Init banner: released APDU transport after snapshot.")

    def _prepare_start_snapshot_basic_channel(self) -> None:
        orchestrator = getattr(self, "orchestrator", None)
        active_channel = int(getattr(orchestrator, "_es10b_logical_channel", 0) or 0)
        if active_channel > 0:
            close_method = getattr(orchestrator, "_close_es10b_logical_channel", None)
            if callable(close_method):
                try:
                    close_method("INIT-BANNER")
                except Exception:
                    pass
            else:
                try:
                    self.apdu_channel.send(
                        bytes([0x00, 0x70, 0x80, active_channel & 0xFF, 0x00]),
                        f"INIT-BANNER: CLOSE LOGICAL CHANNEL {active_channel}",
                    )
                except Exception:
                    pass
        if orchestrator is not None:
            orchestrator._es10b_logical_channel = 0
            orchestrator._phase_connect_complete = False
            orchestrator._use_stk_mode_for_es10b_store_data = False

        try:
            self.apdu_channel.send(
                TERMINAL_CAPABILITY_LPAD_IPAD,
                "INIT-BANNER: TERMINAL CAPABILITY",
            )
        except Exception as error:
            print(f"[*] Init banner: TERMINAL CAPABILITY skipped ({error}).")

        aid = bytes(getattr(self.cfg, "AID_ISD_R", b"") or b"")
        if len(aid) == 0:
            aid = bytes.fromhex("A0000005591010FFFFFFFF8900000100")
        try:
            self.apdu_channel.send(
                b"\x00\xA4\x04\x00" + bytes([len(aid)]) + aid,
                "INIT-BANNER: SELECT ISD-R CH0",
            )
        except Exception as error:
            print(f"[*] Init banner: SELECT ISD-R on CH0 skipped ({error}).")
            return
        try:
            self.apdu_channel.send(bytes.fromhex("80F2000C00"), "INIT-BANNER: STATUS CH0")
        except Exception as error:
            print(f"[*] Init banner: STATUS on CH0 skipped ({error}).")

    def _set_cached_poll_target_fqdns(self, targets: List[str]) -> None:
        cached_targets: List[str] = []
        for fqdn_value in targets:
            normalized_fqdn = str(fqdn_value).strip()
            if len(normalized_fqdn) == 0:
                continue
            if normalized_fqdn in cached_targets:
                continue
            cached_targets.append(normalized_fqdn)
        self._cached_poll_target_fqdns = cached_targets

    def _cache_poll_target_fqdns_from_eim_summary(self, eim_summary: Dict[str, Any]) -> None:
        if isinstance(eim_summary, dict) is False:
            self._set_cached_poll_target_fqdns([])
            return
        entries = eim_summary.get("entries", [])
        if isinstance(entries, list) is False:
            self._set_cached_poll_target_fqdns([])
            return
        targets: List[str] = []
        for entry in entries:
            if isinstance(entry, dict) is False:
                continue
            fqdn_value = str(entry.get("eim_fqdn", "")).strip()
            if len(fqdn_value) == 0:
                continue
            targets.append(fqdn_value)
        self._set_cached_poll_target_fqdns(targets)

    def _cache_poll_target_fqdns_from_eim_response(self, response: bytes) -> None:
        if len(response) == 0:
            self._set_cached_poll_target_fqdns([])
            return
        self._cache_poll_target_fqdns_from_eim_summary(
            self._summarize_eim_configuration_response(response)
        )

    def _resolve_cached_poll_target_fqdns(self) -> list[str]:
        return list(self._cached_poll_target_fqdns)

    def _invalidate_poll_target_cache(self) -> None:
        self._cached_poll_target_fqdns = []

    def _print_help(self, include_expert: bool = False) -> None:
        print(f"\n{self._style.bold}{self._style.header}eSIM Relay Command Groups{self._style.end}")
        print("  Add --debug to card-facing commands for full raw APDU hex tracing.")
        print(f"  {LOG_FLAG_HELP}")
        sections = self._help_sections(include_expert=include_expert)
        for title, section in sections:
            rows = self._get_help_rows(section, include_expert=include_expert)
            if len(rows) == 0:
                continue
            heading_color = self._help_section_color(section)
            print(f"\n{heading_color}{title}:{self._style.end}")
            self._print_help_rows(rows)

    def _help_section_color(self, section: str) -> str:
        if section == self.HELP_SECTION_UTILITIES:
            return self._style.cyan
        if section == self.HELP_SECTION_LPAD:
            return self._style.header
        if section == self.HELP_SECTION_IPAD:
            return self._style.green
        if section == self.HELP_SECTION_EXPERT:
            return self._style.red
        return self._style.header

    def _help_sections(self, include_expert: bool = False) -> List[Tuple[str, str]]:
        sections = [
            ("Relay Utilities", self.HELP_SECTION_UTILITIES),
            ("LPAd", self.HELP_SECTION_LPAD),
            ("IPAd", self.HELP_SECTION_IPAD),
        ]
        if include_expert:
            sections.append(("Expert / Compatibility", self.HELP_SECTION_EXPERT))
        return sections

    def _get_help_rows(self, section: str, include_expert: bool = False) -> List[Tuple[str, str]]:
        rows: List[Tuple[str, str]] = []
        for command_name in self._primary_commands:
            spec = self._commands[command_name]
            if spec.section != section:
                continue
            if include_expert is False and spec.visible_in_help is False:
                continue
            rows.append((spec.usage, spec.description))
        return rows

    def _split_command(self, line: str) -> Tuple[str, str]:
        parts = line.split(maxsplit=1)
        if len(parts) == 1:
            return parts[0], ""
        return parts[0], parts[1].strip()

    def _register_commands(self) -> None:
        # Policy legend:
        #   SHARED     -> no card touch or purely local config; no session reset
        #   SOFT_RESET -> card reads / light writes; clear ephemeral crypto+STK
        #                 state but keep the transport + logical channel alive
        #   HARD_RESET -> crypto flows and profile-state changes; close the
        #                 logical channel and re-run connect + load-credentials
        self._add_command(
            "HELP",
            "HELP [EXPERT]",
            "Show command list",
            self._cmd_help,
            aliases=["H", "?"],
            section=self.HELP_SECTION_UTILITIES,
            session_policy=SessionPolicy.SHARED,
        )
        self._add_command(
            "HELP-ALL",
            "HELP-ALL",
            "Show full command list",
            self._cmd_help_all,
            section=self.HELP_SECTION_EXPERT,
            visible_in_help=False,
            session_policy=SessionPolicy.SHARED,
        )
        self._add_command(
            "SCAN",
            "SCAN",
            "Refresh card snapshot",
            self._cmd_scan,
            aliases=["INFO"],
            section=self.HELP_SECTION_UTILITIES,
            session_policy=SessionPolicy.SOFT_RESET,
        )
        self._add_command(
            "RESET",
            "RESET",
            "Reset card and reinitialize session",
            self._cmd_reset,
            section=self.HELP_SECTION_UTILITIES,
            session_policy=SessionPolicy.HARD_RESET,
        )
        self._add_command(
            "GET-EID",
            "GET-EID",
            "Read and decode EID value",
            self._cmd_get_eid,
            section=self.HELP_SECTION_EXPERT,
            visible_in_help=False,
            session_policy=SessionPolicy.SOFT_RESET,
        )
        self._add_command(
            "STATUS",
            "STATUS",
            "Decode EuiccConfiguredData fields",
            self._cmd_status,
            section=self.HELP_SECTION_UTILITIES,
            session_policy=SessionPolicy.SOFT_RESET,
        )
        self._add_command(
            "PORTS",
            "PORTS",
            "List the eSIM ports of the card session (one LSI per port; SGP.22 MEP)",
            self._cmd_ports,
            section=self.HELP_SECTION_UTILITIES,
            session_policy=SessionPolicy.SHARED,
        )
        self._add_command(
            "PORT",
            "PORT <n>|RESET",
            "Under MEP-B move the ISD-R to eSIM port n between RSP sessions; PORT RESET resets the current port's LSE",
            self._cmd_port,
            section=self.HELP_SECTION_UTILITIES,
            session_policy=SessionPolicy.SHARED,
        )
        self._add_command(
            "LIST",
            "LIST",
            "List profile metadata",
            self._cmd_list,
            section=self.HELP_SECTION_UTILITIES,
            session_policy=SessionPolicy.SOFT_RESET,
        )
        self._add_command(
            "GET-SMDP",
            "GET-SMDP",
            "Show default SM-DP+ values",
            self._cmd_get_smdp,
            section=self.HELP_SECTION_EXPERT,
            visible_in_help=False,
            session_policy=SessionPolicy.SOFT_RESET,
        )
        self._add_command(
            "GET-ES9",
            "GET-ES9",
            "Show active ES9 base URL",
            self._cmd_get_es9,
            section=self.HELP_SECTION_EXPERT,
            visible_in_help=False,
            session_policy=SessionPolicy.SHARED,
        )
        self._add_command(
            "SET-ES9",
            "SET-ES9 [--persist] <url>",
            "Set active ES9 base URL",
            self._cmd_set_es9,
            section=self.HELP_SECTION_EXPERT,
            visible_in_help=False,
            session_policy=SessionPolicy.SHARED,
        )
        self._add_command(
            "SET-ES9-TLS",
            "SET-ES9-TLS [--persist] <on|off>",
            "Set ES9 TLS verification mode",
            self._cmd_set_es9_tls,
            section=self.HELP_SECTION_EXPERT,
            visible_in_help=False,
            session_policy=SessionPolicy.SHARED,
        )
        self._add_command(
            "SET-ES9-CA",
            "SET-ES9-CA [--persist] <pemPath|NONE>",
            "Set ES9 CA bundle path",
            self._cmd_set_es9_ca,
            section=self.HELP_SECTION_EXPERT,
            visible_in_help=False,
            session_policy=SessionPolicy.SHARED,
        )
        self._add_command(
            "ES9-CERT-INFO",
            "ES9-CERT-INFO",
            "Inspect ES9 TLS certificate",
            self._cmd_es9_cert_info,
            section=self.HELP_SECTION_EXPERT,
            visible_in_help=False,
            session_policy=SessionPolicy.SHARED,
        )
        self._add_command(
            "SET-SMDP",
            "SET-SMDP <address>",
            "Set default SM-DP+ address on card",
            self._cmd_set_smdp,
            section=self.HELP_SECTION_EXPERT,
            visible_in_help=False,
            session_policy=SessionPolicy.SOFT_RESET,
        )
        self._add_command(
            "VERIFY-SCP11",
            "VERIFY-SCP11 [matchingId]",
            "Run SCP11 auth verification only",
            self._cmd_verify_scp11,
            section=self.HELP_SECTION_EXPERT,
            visible_in_help=False,
            # VERIFY-SCP11 owns its own connect / load-credentials calls
            # because each step feeds the self-diagnostic check table.
            # Run under SOFT_RESET so any prior ephemeral crypto state is
            # wiped before the explicit step-by-step checks begin.
            session_policy=SessionPolicy.SOFT_RESET,
        )
        self._add_command(
            "FLOW",
            "FLOW [matchingId]",
            "Run SCP11 flow",
            self._cmd_flow,
            section=self.HELP_SECTION_EXPERT,
            visible_in_help=False,
            trigger_notification_sync=True,
            session_policy=SessionPolicy.HARD_RESET,
        )
        self._add_command(
            "DOWNLOAD-PROFILE",
            "DOWNLOAD-PROFILE <activation>",
            "LPAd profile download via activation code (a bare code on the line runs it too)",
            self._cmd_download_activation_code,
            aliases=["DOWNLOAD-AC"],
            section=self.HELP_SECTION_LPAD,
            trigger_notification_sync=True,
            session_policy=SessionPolicy.HARD_RESET,
        )
        self._add_command(
            "EXIT",
            "EXIT",
            "Leave SCP11 shell",
            self._cmd_exit,
            aliases=["QUIT", "Q"],
            section=self.HELP_SECTION_UTILITIES,
            session_policy=SessionPolicy.SHARED,
        )
        self._add_command(
            "QA",
            "QA",
            "Leave SCP11 shell and exit YggdraSIM",
            self._cmd_quit_all,
            section=self.HELP_SECTION_UTILITIES,
            session_policy=SessionPolicy.SHARED,
        )

        self._add_command(
            "GET-EUICC-INFO1",
            "GET-EUICC-INFO1",
            "ES10a.GetEuiccInfo1",
            self._cmd_get_euicc_info1,
            section=self.HELP_SECTION_EXPERT,
            visible_in_help=False,
            session_policy=SessionPolicy.SOFT_RESET,
        )
        self._add_command(
            "GET-EUICC-INFO2",
            "GET-EUICC-INFO2",
            "ES10a.GetEuiccInfo2",
            self._cmd_get_euicc_info2,
            section=self.HELP_SECTION_EXPERT,
            visible_in_help=False,
            session_policy=SessionPolicy.SOFT_RESET,
        )
        self._add_command(
            "GET-RAT",
            "GET-RAT",
            "ES10b.GetRAT",
            self._cmd_get_rat,
            section=self.HELP_SECTION_EXPERT,
            visible_in_help=False,
            session_policy=SessionPolicy.SOFT_RESET,
        )
        self._add_command(
            "GET-NOTIFICATIONS",
            "GET-NOTIFICATIONS",
            "ES10b.RetrieveNotificationsList",
            self._cmd_get_notifications,
            section=self.HELP_SECTION_EXPERT,
            visible_in_help=False,
            session_policy=SessionPolicy.SOFT_RESET,
        )
        self._add_command(
            "REMOVE-NOTIFICATION",
            "REMOVE-NOTIFICATION <seq>",
            "ES10b.RemoveNotificationFromList",
            self._cmd_remove_notification,
            section=self.HELP_SECTION_EXPERT,
            visible_in_help=False,
            session_policy=SessionPolicy.SOFT_RESET,
        )
        self._add_command(
            "CLEAR-NOTIFICATIONS",
            "CLEAR-NOTIFICATIONS",
            "Clear queued ES10b notifications",
            self._cmd_clear_notifications,
            section=self.HELP_SECTION_EXPERT,
            visible_in_help=False,
            session_policy=SessionPolicy.SOFT_RESET,
        )
        self._add_command(
            "ENABLE-PROFILE",
            "ENABLE-PROFILE <iccid-or-aid> [port=N] [refresh=yes|no]",
            "ES10c.EnableProfile",
            self._cmd_enable_profile,
            section=self.HELP_SECTION_LPAD,
            trigger_notification_sync=True,
            session_policy=SessionPolicy.HARD_RESET,
        )
        self._add_command(
            "DISABLE-PROFILE",
            "DISABLE-PROFILE <iccid-or-aid> [refresh=yes|no]",
            "ES10c.DisableProfile",
            self._cmd_disable_profile,
            section=self.HELP_SECTION_LPAD,
            trigger_notification_sync=True,
            session_policy=SessionPolicy.HARD_RESET,
        )
        self._add_command(
            "DELETE-PROFILE",
            "DELETE-PROFILE <iccid-or-aid>",
            "ES10c.DeleteProfile",
            self._cmd_delete_profile,
            section=self.HELP_SECTION_LPAD,
            trigger_notification_sync=True,
            session_policy=SessionPolicy.HARD_RESET,
        )
        self._add_command(
            "AIDS",
            "AIDS",
            "List AID aliases loaded from Admin registry",
            self._cmd_aids,
            section=self.HELP_SECTION_EXPERT,
            visible_in_help=False,
            session_policy=SessionPolicy.SHARED,
        )
        self._add_command(
            "READ-METADATA",
            "READ-METADATA [22|32]",
            "Read metadata",
            self._cmd_read_metadata,
            section=self.HELP_SECTION_EXPERT,
            visible_in_help=False,
            session_policy=SessionPolicy.SOFT_RESET,
        )
        self._add_command(
            "GET-POL",
            "GET-POL <id|aid|alias>",
            "Read profile policy",
            self._cmd_get_pol,
            section=self.HELP_SECTION_EXPERT,
            visible_in_help=False,
            session_policy=SessionPolicy.SOFT_RESET,
        )
        self._add_command(
            "SET-POL",
            "SET-POL <id|aid|alias> <hex>",
            "Guarded POL update",
            self._cmd_set_pol,
            section=self.HELP_SECTION_EXPERT,
            visible_in_help=False,
            session_policy=SessionPolicy.SOFT_RESET,
        )
        self._add_command(
            "METADATA",
            "METADATA <id|aid|alias>",
            "Read profile metadata",
            self._cmd_get_metadata,
            aliases=["GET-METADATA"],
            section=self.HELP_SECTION_UTILITIES,
            session_policy=SessionPolicy.SOFT_RESET,
        )
        self._add_command(
            "STORE-METADATA",
            "STORE-METADATA <id|aid|alias> <hex>",
            "Guarded metadata update",
            self._cmd_store_metadata,
            section=self.HELP_SECTION_EXPERT,
            visible_in_help=False,
            session_policy=SessionPolicy.SOFT_RESET,
        )
        self._add_command(
            "GET-CERTS",
            "GET-CERTS",
            "ES10b.GetCerts",
            self._cmd_get_certs,
            section=self.HELP_SECTION_EXPERT,
            visible_in_help=False,
            session_policy=SessionPolicy.SOFT_RESET,
        )
        self._add_command(
            "GET-EIM-CONFIG",
            "GET-EIM-CONFIG",
            "ES10b.GetEimConfigurationData (SGP.32)",
            self._cmd_get_eim_config,
            section=self.HELP_SECTION_EXPERT,
            visible_in_help=False,
            session_policy=SessionPolicy.SOFT_RESET,
        )
        # SHARED: no card transport is held while the operator types; the
        # handler opens one around the send, after the confirmation.
        self._add_command(
            "ADD-INITIAL-EIM",
            "ADD-INITIAL-EIM",
            "Wizard: build ES10b.AddInitialEim, then send eUICCMemoryReset + AddInitialEim",
            self._cmd_add_initial_eim,
            section=self.HELP_SECTION_IPAD,
            session_policy=SessionPolicy.SHARED,
        )
        self._add_command(
            "EIM-CERT-STORE",
            "EIM-CERT-STORE [LIST|IMPORT <file> [name] [--overwrite]|RENAME <old> <new>|REMOVE <name>|"
            "VALUES|EDIT <field> <old> <new>|FORGET <field> <value>|CONFIGS|CONFIG-RENAME <old> <new>|"
            "CONFIG-DELETE <name>]",
            "Certificates, saved values and configurations of the AddInitialEim builder",
            self._cmd_eim_cert_store,
            section=self.HELP_SECTION_IPAD,
            session_policy=SessionPolicy.SHARED,
        )
        self._add_command(
            "GET-ALL-DATA",
            "GET-ALL-DATA",
            "Dump consolidated eUICC and eIM data",
            self._cmd_get_all_data,
            section=self.HELP_SECTION_EXPERT,
            visible_in_help=False,
            session_policy=SessionPolicy.SOFT_RESET,
        )
        self._add_command(
            "DISCOVER",
            "DISCOVER",
            "IPAd consolidated eUICC and eIM discovery",
            self._cmd_eim_discover,
            aliases=["EIM-DISCOVER"],
            section=self.HELP_SECTION_IPAD,
            session_policy=SessionPolicy.SOFT_RESET,
        )
        self._add_command(
            "EIM-AUTHENTICATE",
            "EIM-AUTHENTICATE [matchingId]",
            "SGP.32/SGP.22 authentication phase",
            self._cmd_eim_authenticate,
            section=self.HELP_SECTION_EXPERT,
            visible_in_help=False,
            session_policy=SessionPolicy.HARD_RESET,
        )
        self._add_command(
            "DOWNLOAD",
            "DOWNLOAD [matchingId] [--<n>[,<n>...]]",
            "IPAd eIM package request and relay flow (--n selects configured eIM entries)",
            self._cmd_eim_download,
            aliases=["EIM-DOWNLOAD"],
            section=self.HELP_SECTION_IPAD,
            trigger_notification_sync=True,
            session_policy=SessionPolicy.HARD_RESET,
        )
        self._add_command(
            "DEVICE-FUNCTION",
            DEVICE_FUNCTION_USAGE,
            "IPAd ES10b.ProfileRollback / ExecuteFallbackMechanism / ReturnFromFallback, then tell the eIM "
            "(report=no: the next poll of this session reports it; a --cmd batch loses it at exit)",
            self._cmd_device_function,
            section=self.HELP_SECTION_IPAD,
            trigger_notification_sync=True,
            session_policy=SessionPolicy.HARD_RESET,
        )
        self._add_command(
            "EIM-LISTEN",
            EIM_LISTEN_USAGE,
            "IPAd eIM package injection: answer ESipa.TransferEimPackage until Ctrl-C (loopback HTTP, or HTTPS)",
            self._cmd_eim_listen,
            section=self.HELP_SECTION_IPAD,
            session_policy=SessionPolicy.HARD_RESET,
            runs_own_connect=True,
            long_running=True,
        )
        self._add_command(
            "EIM-LISTEN-CERT",
            EIM_LISTEN_CERT_USAGE,
            "Make the self-signed certificate EIM-LISTEN serves HTTPS with",
            self._cmd_eim_listen_cert,
            section=self.HELP_SECTION_IPAD,
            session_policy=SessionPolicy.SHARED,
        )

    def _add_command(
        self,
        name: str,
        usage: str,
        description: str,
        handler: Callable[[str], bool],
        aliases: Optional[List[str]] = None,
        section: str = "core",
        visible_in_help: bool = True,
        trigger_notification_sync: bool = False,
        session_policy: str = SessionPolicy.SHARED,
        runs_own_connect: bool = False,
        long_running: bool = False,
    ) -> None:
        spec = CommandSpec(
            name=name,
            usage=usage,
            description=description,
            handler=handler,
            scaffold=False,
            section=section,
            visible_in_help=visible_in_help,
            trigger_notification_sync=trigger_notification_sync,
            session_policy=session_policy,
            runs_own_connect=runs_own_connect,
            long_running=long_running,
        )
        self._commands[name] = spec
        self._primary_commands.append(name)

        if aliases is not None:
            for alias in aliases:
                self._commands[alias] = spec

    def _cmd_help(self, argument: str) -> bool:
        help_mode = argument.strip().upper()
        if len(help_mode) == 0:
            if self._help_pane_locked:
                self._refresh_locked_help_pane()
                print("[*] Help pane refreshed (pinned on top half).")
            else:
                self._print_help()
            return True

        if help_mode in ["ALL", "EXPERT"]:
            self._print_help(include_expert=True)
            return True

        print("[!] Usage: HELP [EXPERT]")
        return True

    def _cmd_help_all(self, _: str) -> bool:
        self._print_help(include_expert=True)
        return True

    def _cmd_scan(self, _: str) -> bool:
        self._print_start_snapshot(announce_when_pinned=True)
        return True

    def _cmd_reset(self, _: str) -> bool:
        # The HARD_RESET session policy has already closed the logical
        # channel, cleared ephemeral state, and re-run the connect /
        # load-credentials phases before this handler fires. The only
        # remaining work is to re-announce readiness and refresh the
        # snapshot pane so the operator sees an up-to-date summary.
        if self._session_dirty:
            # Fallback path: policy did not fire (e.g. session still
            # marked clean). Do the reinit explicitly so RESET always
            # has reconnect semantics regardless of caller state.
            self._reset_card_session_hard(reason="RESET")
        print(f"{self._style.green}[+] Relay shell ready.{self._style.end}")
        self._print_start_snapshot(announce_when_pinned=True)
        return True

    def _cmd_get_eid(self, _: str) -> bool:
        eid = self._get_eid()
        if len(eid) == 0:
            print("[*] EID: (unavailable)")
            return True
        print(f"[*] EID: {eid}")
        return True

    def _cmd_status(self, _: str) -> bool:
        self._print_configured_status()
        return True

    def _cmd_ports(self, argument: str) -> bool:
        return self._run_port_verb("PORTS", argument)

    def _cmd_port(self, argument: str) -> bool:
        return self._run_port_verb("PORT", argument)

    def _run_port_verb(self, command: str, argument: str) -> bool:
        from yggdrasim_common.esim_port_args import FAMILY_ESIM, shell_port_verb

        cfg = getattr(getattr(self, "client", None), "cfg", None)
        shell_port_verb(
            command,
            argument,
            family=FAMILY_ESIM,
            connection=getattr(getattr(self, "apdu_channel", None), "_conn", None),
            reader_index=int(getattr(cfg, "READER_INDEX", 0) or 0),
            reader_name=str(getattr(cfg, "READER_NAME", "") or ""),
        )
        return True

    def _cmd_list(self, _: str) -> bool:
        self._print_profiles()
        return True

    def _cmd_get_smdp(self, _: str) -> bool:
        self._get_smdp_address()
        return True

    def _cmd_set_smdp(self, argument: str) -> bool:
        self._set_smdp_address(argument)
        return True

    def _cmd_get_es9(self, _: str) -> bool:
        self._print_es9_base_url()
        return True

    def _cmd_set_es9(self, argument: str) -> bool:
        tokens = argument.strip().split()
        if len(tokens) == 0:
            print("[!] Usage: SET-ES9 [--persist] <https://host[:port][/base]>")
            return True

        persist = False
        url_tokens: List[str] = []
        for token in tokens:
            if token == "--persist":
                persist = True
                continue
            url_tokens.append(token)

        if len(url_tokens) != 1:
            print("[!] Usage: SET-ES9 [--persist] <https://host[:port][/base]>")
            return True

        url_text = url_tokens[0]
        if url_text.lower().startswith("http://") is False and url_text.lower().startswith("https://") is False:
            print("[!] ES9 URL must start with http:// or https://")
            return True

        set_ok = self._set_es9_base_url(url_text, source="manual")
        if set_ok is False:
            return True

        if persist:
            self._persist_es9_base_url(self.current_es9_base_url)
        return True

    def _cmd_set_es9_tls(self, argument: str) -> bool:
        tokens = argument.strip().split()
        if len(tokens) == 0:
            print("[!] Usage: SET-ES9-TLS [--persist] <on|off>")
            return True

        persist = False
        mode_tokens: List[str] = []
        for token in tokens:
            if token == "--persist":
                persist = True
                continue
            mode_tokens.append(token)

        if len(mode_tokens) != 1:
            print("[!] Usage: SET-ES9-TLS [--persist] <on|off>")
            return True

        value = mode_tokens[0].strip().lower()
        if value in ["on", "true", "1", "yes"]:
            enabled = True
        elif value in ["off", "false", "0", "no"]:
            enabled = False
        else:
            print("[!] TLS mode must be on|off.")
            return True

        set_ok = self._set_es9_tls_verify(enabled)
        if set_ok is False:
            return True

        if persist:
            self._persist_es9_verify_tls(self.current_es9_verify_tls)
        return True

    def _cmd_set_es9_ca(self, argument: str) -> bool:
        tokens = argument.strip().split()
        if len(tokens) == 0:
            print("[!] Usage: SET-ES9-CA [--persist] <pemPath|NONE>")
            return True

        persist = False
        path_tokens: List[str] = []
        for token in tokens:
            if token == "--persist":
                persist = True
                continue
            path_tokens.append(token)

        if len(path_tokens) != 1:
            print("[!] Usage: SET-ES9-CA [--persist] <pemPath|NONE>")
            return True

        ca_input = path_tokens[0].strip()
        if ca_input.upper() == "NONE":
            ca_input = ""

        set_ok = self._set_es9_ca_bundle_path(ca_input)
        if set_ok is False:
            return True

        if persist:
            self._persist_es9_ca_bundle_path(self.current_es9_ca_bundle_path)
        return True

    def _cmd_es9_cert_info(self, _: str) -> bool:
        self._print_es9_cert_info()
        return True

    def _cmd_flow(self, argument: str) -> bool:
        self._run_full_flow(argument)
        return True

    def _cmd_verify_scp11(self, argument: str) -> bool:
        matching_id = argument.strip()
        self._verify_scp11_authentication(matching_id=matching_id)
        return True

    def _cmd_download_activation_code(self, argument: str) -> bool:
        self._download_activation_code(argument)
        return True

    def _cmd_exit(self, _: str) -> bool:
        self._save_history()
        print(f"{self._style.cyan}[*] Session closed.{self._style.end}")
        return False

    def _cmd_quit_all(self, _: str) -> bool:
        self._save_history()
        print(f"{self._style.cyan}[*] Session closed.{self._style.end}")
        quit_all()

    def _cmd_scaffold(self, command_name: str) -> bool:
        print(
            f"{self._style.yellow}[*] {command_name} is scaffolded and reserved for upcoming "
            f"SGP.22/SGP.32 expansion.{self._style.end}"
        )
        print(f"{self._style.yellow}[*] Keep using SCAN / STATUS / LIST / FLOW for now.{self._style.end}")
        return True

    def _cmd_get_euicc_info1(self, _: str) -> bool:
        self._run_retrieve_command("GetEuiccInfo1", bytes.fromhex("BF2000"), root_tag=0xBF20)
        return True

    def _cmd_get_euicc_info2(self, _: str) -> bool:
        self._run_retrieve_command("GetEuiccInfo2", bytes.fromhex("BF2200"), root_tag=0xBF22)
        return True

    def _cmd_get_rat(self, _: str) -> bool:
        self._run_retrieve_command("GetRAT", bytes.fromhex("BF4300"), root_tag=0xBF43)
        return True

    def _cmd_get_notifications(self, _: str) -> bool:
        self._run_retrieve_command("RetrieveNotificationsList", bytes.fromhex("BF2B00"), root_tag=0xBF2B)
        return True

    def _cmd_remove_notification(self, argument: str) -> bool:
        seq_text = argument.strip()
        if len(seq_text) == 0:
            print("[!] Usage: REMOVE-NOTIFICATION <seq>")
            return True

        seq_value = self._parse_integer_value(seq_text)
        if seq_value is None:
            print("[!] Sequence number must be decimal or hex (prefix 0x).")
            return True
        if seq_value < 0:
            print("[!] Sequence number must be non-negative.")
            return True

        payload = self._build_remove_notification_payload(seq_value)
        self._execute_result_command(
            title=f"RemoveNotificationFromList seq={seq_value}",
            payload=payload,
            result_outer_tag=self.TAG_REMOVE_NOTIFICATION,
        )
        return True

    def _cmd_clear_notifications(self, argument: str) -> bool:
        if len(argument.strip()) > 0:
            print("[!] Usage: CLEAR-NOTIFICATIONS")
            return True
        self._clear_notifications_internal(quiet=False)
        return True

    def _cmd_enable_profile(self, argument: str) -> bool:
        return self._run_profile_state_with_port_options(
            argument, self.TAG_ENABLE_PROFILE, "EnableProfile", "ENABLE-PROFILE"
        )

    def _cmd_disable_profile(self, argument: str) -> bool:
        return self._run_profile_state_with_port_options(
            argument, self.TAG_DISABLE_PROFILE, "DisableProfile", "DISABLE-PROFILE"
        )

    def _run_profile_state_with_port_options(
        self, argument: str, func_tag: int, action_label: str, command_name: str
    ) -> bool:
        """``port=N`` (targetEsimPort, Enable only) and ``refresh=yes|no`` (refreshFlag) for this command."""
        from yggdrasim_common.esim_port_args import split_profile_state_options

        try:
            words, target_port, refresh = split_profile_state_options(argument.split())
        except ValueError as error:
            print(f"{self._style.red}[!] {command_name}: {error}{self._style.end}")
            return True
        if func_tag == self.TAG_DISABLE_PROFILE:
            target_port = None
        self.esim_target_port, self.esim_refresh = target_port, refresh
        try:
            self._run_profile_state_command(
                identifier=" ".join(words).strip(),
                func_tag=func_tag,
                action_label=action_label,
                command_name=command_name,
            )
        finally:
            self.esim_target_port, self.esim_refresh = None, None
        return True

    def _cmd_delete_profile(self, argument: str) -> bool:
        self._run_profile_state_command(
            identifier=argument.strip(),
            func_tag=self.TAG_DELETE_PROFILE,
            action_label="DeleteProfile",
            command_name="DELETE-PROFILE",
        )
        return True

    def _cmd_aids(self, _: str) -> bool:
        self._print_aid_registry()
        return True

    def _cmd_read_metadata(self, argument: str) -> bool:
        _ = argument
        entries = self._collect_profile_metadata()
        print(f"\n{self._style.bold}[+] Profile Metadata Summary{self._style.end}")
        if len(entries) == 0:
            print("    | (No metadata entries)")
            return True

        print("ICCID                 AID / Alias                               State     Class  PPR")
        print("-" * 104)
        for entry in entries:
            aid_alias = self._resolve_alias_for_aid(entry.aid)
            aid_display = entry.aid
            if aid_alias is not None:
                aid_display = f"{entry.aid} ({aid_alias})"
            ppr_display = entry.profile_policy_rules_hex
            if len(ppr_display) == 0:
                ppr_display = "-"
            print(
                f"{entry.iccid:<20} {aid_display[:40]:<40} {entry.state:<9} "
                f"{entry.profile_class:<6} {ppr_display}"
            )
        return True

    def _cmd_get_pol(self, argument: str) -> bool:
        target = argument.strip()
        if len(target) == 0:
            print("[!] Usage: GET-POL <id|aid|alias>")
            return True

        metadata = self._find_profile_metadata(target)
        if metadata is None:
            print(f"{self._style.red}[!] Profile target not found: {target}{self._style.end}")
            return True

        print(f"\n{self._style.bold}[+] Profile Policy Rules{self._style.end}")
        print(f"    | ICCID               : {metadata.iccid}")
        print(f"    | AID                 : {metadata.aid}")
        if len(metadata.profile_policy_rules_hex) == 0:
            print("    | PPR Raw             : (not present)")
            print("    | Decoded             : none")
            return True

        decoded = self._decode_ppr_ids(metadata.profile_policy_rules_hex)
        print(f"    | PPR Raw             : {metadata.profile_policy_rules_hex}")
        print(f"    | Decoded             : {decoded}")
        return True

    def _cmd_set_pol(self, argument: str) -> bool:
        parts = argument.strip().split(maxsplit=1)
        if len(parts) < 2:
            print("[!] Usage: SET-POL <id|aid|alias> <polHex>")
            return True
        target = parts[0]
        pol_hex = parts[1].strip().upper()
        if self._is_hex(pol_hex) is False:
            print("[!] POL payload must be valid hex.")
            return True
        print(f"{self._style.yellow}[*] SET-POL requested for target: {target}{self._style.end}")
        self._print_guarded_provisioning_message()
        return True

    def _cmd_get_metadata(self, argument: str) -> bool:
        target = argument.strip()
        if len(target) == 0:
            print("[!] Usage: GET-METADATA <id|aid|alias>")
            return True

        metadata = self._find_profile_metadata(target)
        if metadata is None:
            print(f"{self._style.red}[!] Profile target not found: {target}{self._style.end}")
            return True

        print(f"\n{self._style.bold}[+] Profile Metadata{self._style.end}")
        print(f"    | ICCID               : {metadata.iccid}")
        aid_alias = self._resolve_alias_for_aid(metadata.aid)
        aid_display = metadata.aid
        if aid_alias is not None:
            aid_display = f"{metadata.aid} ({aid_alias})"
        print(f"    | AID                 : {aid_display}")
        print(f"    | State               : {metadata.state}")
        print(f"    | Profile Class       : {metadata.profile_class}")
        print(f"    | Nickname            : {metadata.nickname}")
        print(f"    | Service Provider    : {metadata.service_provider}")
        print(f"    | Profile Name        : {metadata.profile_name}")
        ppr_display = metadata.profile_policy_rules_hex
        if len(ppr_display) == 0:
            ppr_display = "(not present)"
        print(f"    | Profile Policy Rules: {ppr_display}")
        if len(metadata.additional_fields) > 0:
            print("    | Additional Fields   :")
            for label, value in metadata.additional_fields:
                print(f"    |   {label:<20}: {value}")
        return True

    def _cmd_store_metadata(self, argument: str) -> bool:
        parts = argument.strip().split(maxsplit=1)
        if len(parts) < 2:
            print("[!] Usage: STORE-METADATA <id|aid|alias> <metadataHex>")
            return True
        metadata_hex = parts[1].strip().upper()
        if self._is_hex(metadata_hex) is False:
            print("[!] Metadata payload must be valid hex.")
            return True
        target = parts[0]
        print(f"{self._style.yellow}[*] STORE-METADATA requested for target: {target}{self._style.end}")
        self._print_guarded_provisioning_message()
        return True

    def _cmd_get_certs(self, _: str) -> bool:
        self._run_retrieve_command("GetCerts", bytes.fromhex("BF5600"), root_tag=0xBF56)
        return True

    def _cmd_get_eim_config(self, _: str) -> bool:
        response = self._run_retrieve_command(
            "GetEimConfigurationData",
            bytes.fromhex("BF5500"),
            root_tag=0xBF55,
        )
        if response is not None:
            self._cache_poll_target_fqdns_from_eim_response(response)
        return True

    def _cmd_add_initial_eim(self, argument: str) -> bool:
        """Build AddInitialEim in a wizard, show the run, and send it once confirmed.

        Every run sends eUICCMemoryReset (resetEimConfigData,
        resetImmediateEnableConfig) first: SGP.32 v1.3 §5.9.4 refuses
        AddInitialEim while any eIM Configuration Data is stored.
        """
        from SCP11.shared.eim_builder import (
            EimBuilderError,
            build_add_initial_eim,
            offer_save_configuration,
            run_configured_wizard,
        )

        if len(argument.strip()) > 0:
            print("[!] Usage: ADD-INITIAL-EIM (the wizard asks for each EimConfigurationData member)")
            return True
        print(f"\n{self._style.bold}[+] AddInitialEim wizard (SGP.32 v1.3 §5.9.4){self._style.end}")
        outcome = run_configured_wizard(input, print)
        if outcome is None:
            return True
        try:
            result = build_add_initial_eim(outcome.inputs)
        except EimBuilderError as error:
            print(f"{self._style.red}[!] AddInitialEim not built: {error}{self._style.end}")
            return True
        self._print_add_initial_eim_build(result)
        offer_save_configuration(input, print, outcome.inputs, outcome.configuration)
        print(
            f"\n{self._style.yellow}[!] Warning: sending runs eUICCMemoryReset first: it removes every eIM "
            f"Configuration Data on the card and resets immediate Profile enabling.{self._style.end}"
        )
        while True:
            try:
                answer = input(
                    "  > Send eUICCMemoryReset, then AddInitialEim, to the card? "
                    "[y = send, s = show the full APDU script, Enter = no]: "
                ).strip().upper()
            except (EOFError, KeyboardInterrupt):
                answer = ""
            if answer in ("S", "SCRIPT"):
                self._print_add_initial_eim_script(result)
                continue
            break
        if answer not in ("Y", "YES"):
            print("[-] Nothing was sent.")
            return True
        reason = "ADD-INITIAL-EIM"
        rebuild = self._can_rebuild_command_transport()
        if rebuild:
            self._reset_card_transport_for_command(reason=reason)
        try:
            self._connect_card_for_command(reason=reason)
            self._send_add_initial_eim(result.request)
        finally:
            if rebuild:
                self._disconnect_card_transport_after_command(reason=reason)
            self._session_dirty = True
        return True

    def _send_add_initial_eim_hex(self, argument: str) -> bool:
        """Send a built AddInitialEimRequest given as hex, eUICCMemoryReset first.

        The GUI send step (``scp11_live.add_initial_eim``) builds the request
        from its form and runs this after the connect phase; the outcome is
        left in ``_add_initial_eim_succeeded`` for the stream's final status.
        """
        from SCP11.shared.ber_tlv import read_single_ber_tlv

        self._add_initial_eim_succeeded = False
        try:
            request = bytes.fromhex(str(argument or "").strip())
            tag, _value, _raw = read_single_ber_tlv(request)
        except ValueError as error:
            print(f"{self._style.red}[!] Not an AddInitialEimRequest: {error}{self._style.end}")
            return True
        if tag != b"\xBF\x57":
            print(f"{self._style.red}[!] Not an AddInitialEimRequest: tag {tag.hex().upper()}{self._style.end}")
            return True
        self._add_initial_eim_succeeded = self._send_add_initial_eim(request)
        return True

    def _print_add_initial_eim_build(self, result: Any) -> None:
        print(f"\n{self._style.bold}[+] AddInitialEimRequest{self._style.end}")
        for indent, label, value in result.summary_rows():
            print(f"    | {'  ' * indent}{label:<26}: {value}")
        for finding in result.findings:
            color = self._style.yellow if finding.severity == "warning" else self._style.cyan
            print(f"{color}[*] {finding.severity}: {finding.text}{self._style.end}")
        print(f"\n{self._style.bold}[+] APDU sequence{self._style.end}")
        for step in result.script:
            shown = step.apdu_hex
            if len(step.apdu) > 24:
                shown = f"{step.apdu_hex[:20]}... ({len(step.apdu)} bytes)"
            print(f"    | {step.label:<52} {shown}")

    def _print_add_initial_eim_script(self, result: Any) -> None:
        from SCP11.shared.eim_builder import SCRIPT_CHANNEL_NOTE

        print(f"\n{self._style.bold}[+] APDU script{self._style.end}")
        for step in result.script:
            print(f"    # {step.label}")
            print(f"    {step.apdu_hex}")
        print(f"{self._style.cyan}[*] note: {SCRIPT_CHANNEL_NOTE}{self._style.end}")
        single = result.request_apdu
        print(f"\n{self._style.bold}[+] AddInitialEim as one APDU{self._style.end}")
        print(f"    # {single.label}")
        print(f"    {single.apdu_hex}")

    def _send_add_initial_eim(self, request: bytes) -> bool:
        """Send eUICCMemoryReset, then the AddInitialEimRequest; True when the card answers addInitialEimOk."""
        from SCP11.shared.eim_configuration_data import (
            decode_add_initial_eim_response,
            decode_euicc_memory_reset_response,
            encode_euicc_memory_reset_request,
        )

        reset_request = encode_euicc_memory_reset_request()
        print(f"\n{self._style.cyan}[*] ES10b eUICCMemoryReset: {reset_request.hex().upper()}{self._style.end}")
        try:
            reset_response = self._send_store_data_with_logical_fallback(reset_request, "ES10b: eUICCMemoryReset")
        except OSError as error:
            print(f"{self._style.red}[!] eUICCMemoryReset failed ({error}); AddInitialEim was not sent.{self._style.end}")
            return False
        try:
            reset = decode_euicc_memory_reset_response(reset_response)
        except ValueError as error:
            print(
                f"{self._style.red}[!] The eUICCMemoryReset answer {reset_response.hex().upper() or '(empty)'} "
                f"did not decode ({error}); AddInitialEim was not sent.{self._style.end}"
            )
            return False
        for line in reset.describe():
            print(f"    | {line}")
        if reset.allows_add_initial_eim is False:
            print(f"{self._style.red}[!] eUICCMemoryReset was refused; AddInitialEim was not sent.{self._style.end}")
            return False
        print(f"{self._style.cyan}[*] ES10b AddInitialEim: {len(request)} bytes{self._style.end}")
        response = self._send_store_data_with_logical_fallback(request, "ES10b: AddInitialEim")
        try:
            decoded = decode_add_initial_eim_response(response)
        except ValueError as error:
            print(
                f"{self._style.red}[!] The AddInitialEim answer {response.hex().upper() or '(empty)'} "
                f"did not decode: {error}{self._style.end}"
            )
            return False
        if decoded.ok:
            entries = ", ".join(decoded.entries) or "no entry"
            print(f"{self._style.green}[+] AddInitialEim: addInitialEimOk ({entries}){self._style.end}")
            return True
        print(
            f"{self._style.red}[!] AddInitialEim: addInitialEimError {decoded.error_name} "
            f"({decoded.error_code}){self._style.end}"
        )
        return False

    def _cmd_eim_cert_store(self, argument: str) -> bool:
        from SCP11.shared import eim_builder_store as store
        from yggdrasim_common.secure_files import read_bounded_regular_file

        usage = (
            "[!] Usage: EIM-CERT-STORE [LIST|IMPORT <file> [name] [--overwrite]|RENAME <old> <new>|"
            "REMOVE <name>|VALUES|EDIT <field> <old> <new>|FORGET <field> <value>|CONFIGS|"
            "CONFIG-RENAME <old> <new>|CONFIG-DELETE <name>]"
        )
        try:
            tokens = shlex.split(argument)
        except ValueError as error:
            print(f"[!] EIM-CERT-STORE: {error}")
            return True
        operation = tokens[0].upper() if tokens else "LIST"
        rest = tokens[1:]
        try:
            if operation == "LIST" and not rest:
                entries, problems = store.list_certificates()
                print(f"\n{self._style.bold}[+] eIM certificate store: {store.certificates_dir()}{self._style.end}")
                if not entries:
                    print("    | (no certificate stored; EIM-CERT-STORE IMPORT <file>)")
                for entry in entries:
                    print(f"    | {entry.name:<28}: {entry.summary()}")
                    print(f"    |   {'SubjectKeyIdentifier':<26}: {entry.ski_hex or '(absent)'}")
                    if entry.san_registered_ids:
                        print(f"    |   {'SAN registeredID':<26}: {', '.join(entry.san_registered_ids)}")
                for problem in problems:
                    print(f"{self._style.yellow}[*] {problem}{self._style.end}")
                return True
            if operation == "IMPORT" and 1 <= len(rest) <= 3:
                overwrite = "--overwrite" in [token.lower() for token in rest]
                positional = [token for token in rest if token.lower() != "--overwrite"]
                if not 1 <= len(positional) <= 2:
                    print(usage)
                    return True
                path = Path(positional[0]).expanduser()
                try:
                    raw = read_bounded_regular_file(path, store.MAX_SOURCE_BYTES)
                except (OSError, ValueError) as error:
                    print(f"[!] EIM-CERT-STORE: {path} could not be read: {error}")
                    return True
                name = positional[1] if len(positional) == 2 else ""
                report = store.import_certificates(raw, name=name, overwrite=overwrite)
                for entry in report.stored:
                    print(f"{self._style.green}[+] Stored {entry.name}: {entry.summary()}{self._style.end}")
                    if entry.name in report.same_as:
                        print(f"    | same certificate as the stored {report.same_as[entry.name]}")
                if report.private_keys_dropped:
                    print(f"[*] {report.private_keys_dropped} private key block(s) in the file were not stored.")
                return True
            if operation == "RENAME" and len(rest) == 2:
                renamed, updated = store.rename_certificate(rest[0], rest[1])
                print(f"[+] Renamed {rest[0]} to {renamed}; the saved values follow.")
                if updated:
                    print(f"    | configurations updated: {', '.join(updated)}")
                return True
            if operation == "REMOVE" and len(rest) == 1:
                removed = store.remove_certificate(rest[0])
                print(f"[+] Removed {removed}.")
                users = store.configurations_using_certificate(removed)
                if users:
                    print(
                        f"{self._style.yellow}[*] Configurations still naming {removed}: {', '.join(users)}."
                        f"{self._style.end}"
                    )
                return True
            if operation == "EDIT" and len(rest) == 3:
                if store.edit_value(rest[0], rest[1], rest[2]):
                    print(f"[+] Changed {rest[0]} {rest[1]!r} to {rest[2]!r}.")
                else:
                    print(f"[!] {rest[0]} holds no saved value {rest[1]!r}.")
                return True
            if operation == "CONFIGS" and not rest:
                from SCP11.shared.eim_builder import configuration_summary

                configurations = store.load_configurations()
                print(f"\n{self._style.bold}[+] Configurations: {store.configurations_path()}{self._style.end}")
                if not configurations:
                    print("    | (none saved; ADD-INITIAL-EIM offers to save one after a build)")
                for name in sorted(configurations):
                    print(f"    | {name:<28}: {configuration_summary(configurations[name])}")
                return True
            if operation == "CONFIG-RENAME" and len(rest) == 2:
                print(f"[+] Renamed configuration {rest[0]} to {store.rename_configuration(rest[0], rest[1])}.")
                return True
            if operation == "CONFIG-DELETE" and len(rest) == 1:
                print(f"[+] Deleted configuration {store.delete_configuration(rest[0])}.")
                return True
            if operation == "VALUES" and not rest:
                values = store.load_values()
                print(f"\n{self._style.bold}[+] Saved values: {store.values_path()}{self._style.end}")
                for field_name in store.VALUE_FIELDS:
                    print(f"    | {field_name:<16}: {', '.join(values[field_name]) or '(none)'}")
                return True
            if operation == "FORGET" and len(rest) == 2:
                if store.forget_value(rest[0], rest[1]):
                    print(f"[+] Forgot {rest[0]} {rest[1]!r}.")
                else:
                    print(f"[!] {rest[0]} holds no saved value {rest[1]!r}.")
                return True
        except store.EimBuilderStoreError as error:
            print(f"{self._style.red}[!] EIM-CERT-STORE: {error}{self._style.end}")
            return True
        print(usage)
        return True

    def _cmd_get_all_data(self, argument: str) -> bool:
        if len(argument.strip()) > 0:
            print("[!] Usage: GET-ALL-DATA")
            return True

        return self._run_consolidated_discovery_suite()

    def _run_with_stdout_suppressed(self, func: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        active_capture = getattr(self, "_stdout_capture_buffer", None)
        if active_capture is not None:
            with redirect_stdout(active_capture):
                return func(*args, **kwargs)
        with redirect_stdout(io.StringIO()):
            return func(*args, **kwargs)

    def _run_with_stdout_captured(self, func: Callable[..., Any], *args: Any, **kwargs: Any) -> Tuple[Any, str]:
        buffer = io.StringIO()
        previous_capture = getattr(self, "_stdout_capture_buffer", None)
        self._stdout_capture_buffer = buffer
        try:
            with redirect_stdout(buffer):
                result = func(*args, **kwargs)
            return result, buffer.getvalue()
        finally:
            if previous_capture is None:
                try:
                    delattr(self, "_stdout_capture_buffer")
                except AttributeError:
                    pass
            else:
                self._stdout_capture_buffer = previous_capture

    def _print_init_banner_trace(self, trace_text: str) -> None:
        cleaned = trace_text.strip()
        if len(cleaned) == 0:
            return
        print(f"\n{self._style.header}--- SCP11 Init Banner APDU Trace ---{self._style.end}")
        print(cleaned)
        print(f"{self._style.header}--- End SCP11 Init Banner APDU Trace ---{self._style.end}")

    def _run_scp03_sgp32_get_all_data(self) -> bool:
        if Sgp22Manager is None:
            return self._run_compact_discovery_suite()
        manager = Sgp22Manager(_SCP03RelayTransportAdapter(self.apdu_channel))
        manager.get_sgp32_all_data()
        return True

    def _run_compact_discovery_suite(self) -> bool:
        print(f"\n{self._style.header}=== SGP.32 DISCOVER ==={self._style.end}")

        eid = self._run_with_stdout_suppressed(self._get_eid)
        if len(eid) == 0:
            print("[*] EID: (unavailable)")
        else:
            print(f"[*] EID: {eid}")

        rows = self._run_with_stdout_suppressed(self._fetch_profiles)
        self._print_profiles_table(rows, title="Profiles on Card")

        raw_data = self._run_with_stdout_suppressed(self._get_configured_addresses_raw)
        self._print_configured_status_from_raw(raw_data)

        self._run_retrieve_command_quiet("GetEuiccInfo1", bytes.fromhex("BF2000"), root_tag=0xBF20)
        self._run_retrieve_command_quiet("GetEuiccInfo2", bytes.fromhex("BF2200"), root_tag=0xBF22)
        self._run_retrieve_command_quiet("GetRAT", bytes.fromhex("BF4300"), root_tag=0xBF43)
        self._run_retrieve_command_quiet("RetrieveNotificationsList", bytes.fromhex("BF2B00"), root_tag=0xBF2B)
        self._run_retrieve_command_quiet("GetEimConfigurationData", bytes.fromhex("BF5500"), root_tag=0xBF55)
        self._run_retrieve_command_quiet("GetCerts", bytes.fromhex("BF5600"), root_tag=0xBF56)
        return True

    def _run_consolidated_discovery_suite(self) -> bool:
        print(f"\n{self._style.header}=== SGP.32 Consolidated Data Retrieval ==={self._style.end}")
        print(f"\n{self._style.header}=== Running SGP.22/SGP.32 Scan ==={self._style.end}")
        self._cmd_get_eid("")
        self._cmd_list("")
        self._cmd_status("")
        self._cmd_get_euicc_info1("")
        self._cmd_get_euicc_info2("")
        self._cmd_get_rat("")
        self._cmd_get_notifications("")
        self._cmd_get_eim_config("")
        self._cmd_get_certs("")
        return True

    def _cmd_eim_discover(self, _: str) -> bool:
        return self._run_scp03_sgp32_get_all_data()

    def _cmd_eim_authenticate(self, argument: str) -> bool:
        matching_id = argument.strip()
        print(f"{self._style.cyan}[*] Running authentication phase only...{self._style.end}")
        try:
            self.orchestrator._phase_connect()
            self.orchestrator._bootstrap_es10b_logical_channel()
            self.orchestrator._phase_load_credentials()
            auth_seed = self.orchestrator._phase_authentication_seed(
                matching_id=matching_id,
                smdp_address=self.current_smdp_address,
            )
            self.orchestrator._phase_authenticate_server(auth_seed, matching_id=matching_id)
        except Exception as error:
            print(f"{self._style.red}[!] EIM-AUTHENTICATE failed: {error}{self._style.end}")
            return True

        transaction_id_hex = self.orchestrator.state.transaction_id.hex().upper()
        if len(transaction_id_hex) == 0:
            transaction_id_hex = "(not available)"
        print(f"{self._style.green}[+] Authentication phase completed.{self._style.end}")
        print(f"[*] Transaction ID: {transaction_id_hex}")
        return True

    def _extract_eim_entry_selection(self, argument: str) -> Tuple[str, Optional[List[int]], str]:
        """Split a ``--1`` / ``--1,2`` entry selector out of a DOWNLOAD argument.

        The selector counts from 1 because that is how the eIM configuration
        entries are numbered for the operator; the returned indices are the
        0-based BF55 positions run_eim_poll expects. ``None`` means no selector
        was given, so the sweep covers every configured entry. A malformed
        selector comes back as the third element rather than silently becoming
        a matchingId.
        """
        text = str(argument or "").strip()
        if len(text) == 0:
            return "", None, ""
        try:
            tokens = shlex.split(text)
        except ValueError:
            return text, None, ""
        kept: List[str] = []
        selected: List[int] = []
        for token in tokens:
            if token.startswith("--") is False:
                kept.append(token)
                continue
            usage_error = f"Unrecognised DOWNLOAD option: {token}"
            fields = token[2:].split(",")
            for field_text in fields:
                if field_text.isdigit() is False:
                    return text, None, usage_error
                ordinal = int(field_text)
                if ordinal < 1:
                    return text, None, "eIM entry numbers start at 1."
                index = ordinal - 1
                if index not in selected:
                    selected.append(index)
        if len(selected) == 0:
            # Leave the original text untouched so no quoting survives a
            # shlex round-trip on the common no-selector path.
            return text, None, ""
        return " ".join(kept), selected, ""

    @staticmethod
    def _parse_eim_listen_options(argument: str) -> Tuple[Dict[str, Any], str]:
        """Read the options of EIM-LISTEN; returns them and '' or a problem text."""
        from SCP11.live.transfer_provider import DEFAULT_PORT

        options: Dict[str, Any] = {
            "host": "127.0.0.1", "port": DEFAULT_PORT, "max_calls": None, "idle_seconds": None,
            "keep_notifications": False, "cert": "", "key": "", "client_ca": "",
        }
        known = ("port", "calls", "idle", "notifications", "host", "cert", "key", "client-ca")
        try:
            tokens = shlex.split(str(argument or ""))
        except ValueError as error:
            return options, str(error)
        for token in tokens:
            key, separator, value = token.partition("=")
            name = key.strip().lower()
            try:
                if separator != "=" or name not in known:
                    return options, f"{token!r} is no option of EIM-LISTEN ({', '.join(known)})"
                if name in ("host", "cert", "key", "client-ca"):
                    if len(value.strip()) == 0:
                        return options, f"{name}= needs a value"
                    options[name.replace("-", "_")] = value.strip()
                elif name == "notifications":
                    choice = value.strip().lower()
                    if choice not in ("deliver", "keep"):
                        return options, "notifications is deliver or keep"
                    options["keep_notifications"] = choice == "keep"
                elif name == "port":
                    options["port"] = int(value)
                    if not 0 <= options["port"] <= 65535:
                        return options, "port is 0 (any free port) to 65535"
                elif name == "calls":
                    options["max_calls"] = int(value)
                    if options["max_calls"] < 1:
                        return options, "calls is 1 or more"
                else:
                    options["idle_seconds"] = float(value)
                    if not options["idle_seconds"] > 0:
                        return options, "idle is a number of seconds above 0"
            except ValueError:
                return options, f"{token!r} does not carry a number"
        return options, ""

    def _eim_listen_tls_context(self, options: Dict[str, Any]) -> Tuple[Any, str]:
        """The TLS context EIM-LISTEN was asked for, or None for plain HTTP; '' or a problem text."""
        from SCP11.live.transfer_provider import listener_tls_context
        from SCP11.shared.esipa_transfer import is_loopback

        named = [name for name in ("cert", "key", "client_ca") if len(options[name]) > 0]
        if len(named) == 0:
            if not is_loopback(str(options["host"])):
                return None, ("off the loopback EIM-LISTEN serves HTTPS only: give cert=, key= and client-ca= "
                              "(EIM-LISTEN-CERT makes the first two)")
            return None, ""
        if len(named) != 3:
            return None, "HTTPS takes cert=, key= and client-ca= together"
        if self._terminal_command_lines <= 0:
            # Any other caller (the GUI's action dispatch) would have the server host open files it names.
            return None, "cert=, key= and client-ca= are read from a terminal command line only"
        try:
            context = listener_tls_context(
                os.path.expanduser(options["cert"]),
                os.path.expanduser(options["key"]),
                os.path.expanduser(options["client_ca"]),
            )
        except ValueError as error:
            return None, str(error)
        return context, ""

    def _cmd_eim_listen(self, argument: str) -> bool:
        # Read by a caller that reports the run as a whole (the GUI's stream): True once the listener
        # ran to its end, whatever single calls it refused on the way.
        self._last_eim_listen_ok = False
        options, problem = self._parse_eim_listen_options(argument)
        tls_context = None
        if len(problem) == 0:
            tls_context, problem = self._eim_listen_tls_context(options)
        if len(problem) > 0:
            print(f"{self._style.red}[!] {problem}{self._style.end}")
            print(f"{self._style.yellow}[!] Usage: {EIM_LISTEN_USAGE}{self._style.end}")
            return True
        if tls_context is None:
            where = "on the loopback, plain HTTP"
        else:
            where = f"on {options['host']}, HTTPS with the eIM's client certificate"
        print(
            f"{self._style.cyan}[*] Taking injected eIM packages (ESipa.TransferEimPackage) {where}; "
            f"Ctrl-C stops.{self._style.end}"
        )
        try:
            self.orchestrator.run_eim_listen(
                host=options["host"],
                port=options["port"],
                max_calls=options["max_calls"],
                idle_seconds=options["idle_seconds"],
                keep_notifications=options["keep_notifications"],
                tls_context=tls_context,
                # The stop flag of a caller that can ask for one (the GUI's Cancel); a terminal has Ctrl-C.
                stop=cancel_event_for(self),
            )
            self._last_eim_listen_ok = True
        except Exception as error:
            print(f"{self._style.red}[!] EIM-LISTEN failed: {error}{self._style.end}")
        return True

    def _cmd_eim_listen_cert(self, argument: str) -> bool:
        """Make the self-signed certificate an HTTPS EIM-LISTEN serves, as two files that are never replaced."""
        from SCP11.shared import tls_identity

        usage = f"{self._style.yellow}[!] Usage: {EIM_LISTEN_CERT_USAGE}{self._style.end}"
        if self._terminal_command_lines <= 0:
            print(f"{self._style.red}[!] EIM-LISTEN-CERT writes files: it is read from a terminal command line only."
                  f"{self._style.end}")
            return True
        try:
            tokens = shlex.split(str(argument or ""))
        except ValueError as error:
            print(f"{self._style.red}[!] {error}{self._style.end}")
            print(usage)
            return True
        names: List[str] = []
        out = ""
        for token in tokens:
            if token.lower().startswith("out=") and len(token) > 4:
                out = token[4:]
            elif "=" in token or token.startswith("-"):
                print(f"{self._style.red}[!] {token!r} is neither a name, an address nor out=<directory>.{self._style.end}")
                print(usage)
                return True
            else:
                names.append(token)
        if len(names) == 0:
            print(usage)
            return True
        directory = Path(os.path.expanduser(out)) if len(out) > 0 else Path(ensure_runtime_dir("SCP11", "eim_listen"))
        common_name = names[0] if len(names[0]) <= 64 else "YggdraSIM IPAd"
        try:
            certificate, key = tls_identity.issue_self_signed(common_name, names, role=tls_identity.ROLE_SERVER)
            certificate_path, key_path = tls_identity.write_pair(directory, "eim-listen", certificate, key)
            described = tls_identity.describe(certificate_path)
        except tls_identity.TlsIdentityError as error:
            print(f"{self._style.red}[!] {error}{self._style.end}")
            return True
        print(f"{self._style.green}[+] Listener certificate: {certificate_path}{self._style.end}")
        print(f"    {described}")
        print(f"{self._style.green}[+] Its private key (mode 0600): {key_path}{self._style.end}")
        print(f"[*] EIM-LISTEN host=<address> cert={certificate_path} key={key_path} "
              "client-ca=<the eIM's certificate or its CA>")
        return True

    def _cmd_device_function(self, argument: str) -> bool:
        """DEVICE-FUNCTION: a device-side ES10b function, reported to the eIM (SGP.32 v1.2 §3.3.2, §6.3.2.6)."""
        words = argument.split()
        options: dict[str, bool] = {}
        valid = len(words) > 0 and words[0].lower() in DEVICE_FUNCTIONS
        for word in words[1:] if valid else []:
            key, separator, value = word.partition("=")
            if separator == "" or key.lower() not in ("refresh", "report") or value.lower() not in ("yes", "no"):
                valid = False
                break
            options[key.lower()] = value.lower() == "yes"
        if valid is False:
            print(f"{self._style.yellow}[!] Usage: {DEVICE_FUNCTION_USAGE}{self._style.end}")
            self._notification_sync_attempted = True
            return True
        try:
            self.orchestrator.run_device_function(
                words[0],
                refresh=options.get("refresh", False),
                report=options.get("report", True),
            )
        except Exception as error:
            print(f"{self._style.red}[!] DEVICE-FUNCTION failed: {error}{self._style.end}")
        # The function's own eIM poll, or its sync when not reporting, handled the Notifications.
        self._notification_sync_attempted = True
        return True

    def _cmd_eim_download(self, argument: str) -> bool:
        remaining, entry_indices, selection_error = self._extract_eim_entry_selection(argument)
        if len(selection_error) > 0:
            print(f"{self._style.red}[!] {selection_error}{self._style.end}")
            print(
                f"{self._style.yellow}[!] Usage: DOWNLOAD [matchingId] [--<n>[,<n>...]]"
                f"{self._style.end}"
            )
            # A rejected argument opened no channel, so the DOWNLOAD
            # notification-sync hook has nothing to forward and must not
            # reach a card this command never connected to.
            self._notification_sync_attempted = True
            self._last_eim_download_reached_server = False
            return True
        matching_id = remaining.strip()
        if "$" in matching_id:
            parsed = self._parse_activation_code(matching_id)
            if parsed is not None:
                if entry_indices is not None:
                    print(
                        f"{self._style.yellow}[*] Entry selection does not apply to an activation code; ignored."
                        f"{self._style.end}"
                    )
                print(
                    f"{self._style.yellow}[*] Activation code detected. Redirecting to DOWNLOAD-PROFILE flow."
                    f"{self._style.end}"
                )
                self._download_activation_code(matching_id)
                return True
        if entry_indices is None:
            print(f"{self._style.cyan}[*] Running eIM poll and relay flow...{self._style.end}")
        else:
            ordinals = ", ".join(str(index + 1) for index in entry_indices)
            print(
                f"{self._style.cyan}[*] Running eIM poll and relay flow for configured "
                f"entry(s) {ordinals}...{self._style.end}"
            )
        try:
            if entry_indices is None:
                self.orchestrator.run_eim_poll(matching_id=matching_id)
            else:
                self.orchestrator.run_eim_poll(matching_id=matching_id, entry_index=entry_indices)
        except Exception as error:
            self._last_eim_download_reached_server = False
            print(f"{self._style.red}[!] EIM-DOWNLOAD failed: {error}{self._style.end}")
            return True
        # run_eim_poll already synced pending notifications before
        # closing the logical channel. Prevent the post-command hook
        # from running a redundant ListNotifications on the now-closed
        # channel.
        self._notification_sync_attempted = True
        reached_server = bool(
            getattr(self.orchestrator, "_last_eim_poll_reached_server", False)
        )
        self._last_eim_download_reached_server = reached_server
        failures = int(getattr(self.orchestrator, "_eim_poll_download_failures", 0) or 0)
        if failures > 0:
            last = str(getattr(self.orchestrator, "_eim_poll_last_download_failure", "") or "")
            print(
                f"{self._style.red}[!] EIM-DOWNLOAD: {failures} download(s) an eIM package started failed; "
                f"the eIM was sent the error result. Last: {last}{self._style.end}"
            )
        elif reached_server:
            print(f"{self._style.green}[+] eIM poll flow completed.{self._style.end}")
        else:
            print(
                f"{self._style.yellow}[*] eIM poll flow completed without reaching any configured "
                f"eIM server; on-card notifications left untouched.{self._style.end}"
            )
        return True

    def _collect_snapshot(self) -> CardSnapshot:
        eid = self._get_eid()
        self.current_eid = eid
        issuer_identity = self._get_ecasd_issuer_identity(eid)
        configured_raw = self._get_configured_addresses_raw()
        configured_decoded = self._decode_euicc_configured_data(configured_raw)
        profiles = self._fetch_profiles()
        notification_count = self._get_notification_count()
        euicc_info2_summary, eim_summary = self._collect_discovery_snapshot_summary()
        self._cache_snapshot_eim_poll_metadata(eid, configured_raw)

        inventory_profile = self._inventory.load(eid)
        inventory_target_loaded = False
        inventory_es9_loaded = False
        if len(eid) > 0 and len(inventory_profile) > 0:
            inventory_target_loaded, inventory_es9_loaded = self._apply_inventory_profile(inventory_profile)

        card_default_smdp = configured_decoded.get("default_smdp", "")
        if len(card_default_smdp) > 0:
            if inventory_target_loaded is False:
                self.current_smdp_address = card_default_smdp
            if inventory_es9_loaded is False:
                self._apply_es9_autoderive_from_card(card_default_smdp)
        else:
            if inventory_es9_loaded is False:
                self._warn_es9_placeholder_without_card_default()

        return CardSnapshot(
            eid=eid,
            issuer_number=str(issuer_identity.get("issuer_number", "")).strip(),
            issuer_name=str(issuer_identity.get("issuer_name", "")).strip(),
            configured_raw=configured_raw,
            configured_decoded=configured_decoded,
            profiles=profiles,
            notification_count=notification_count,
            euicc_info2_summary=euicc_info2_summary,
            eim_summary=eim_summary,
        )

    def _cache_snapshot_eim_poll_metadata(self, eid: str, configured_raw: bytes) -> None:
        orchestrator = getattr(self, "orchestrator", None)
        cache_method = getattr(orchestrator, "cache_eim_poll_metadata", None)
        if callable(cache_method) is False:
            return
        cache_method(
            eid=eid,
            euicc_configured_data=configured_raw,
            eim_configuration_data=bytes(getattr(self, "_last_snapshot_eim_configuration_data", b"") or b""),
            euicc_info1=bytes(getattr(self, "_last_snapshot_euicc_info1", b"") or b""),
            euicc_info2=bytes(getattr(self, "_last_snapshot_euicc_info2", b"") or b""),
        )

    def _get_ecasd_issuer_identity(self, eid: str = "") -> Dict[str, str]:
        if Sgp22Manager is not None:
            try:
                manager = Sgp22Manager(_SCP03RelayTransportAdapter(self.apdu_channel))
                identity = manager.get_ecasd_issuer_identity()
                issuer_number = str(identity.get("issuer_number", "")).strip()
                if len(issuer_number) > 0:
                    return identity
            except Exception:
                pass
        return infer_ecasd_issuer_from_eid(eid)

    def _collect_discovery_snapshot_summary(self) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        self._last_snapshot_euicc_info1 = self._fetch_snapshot_retrieve_response_quiet(
            bytes.fromhex("BF2000"),
            "GET: EuiccInfo1",
        )
        self._last_snapshot_euicc_info2 = self._fetch_snapshot_retrieve_response_quiet(
            bytes.fromhex("BF2200"),
            "GET: EuiccInfo2",
        )
        self._last_snapshot_eim_configuration_data = self._fetch_snapshot_retrieve_response_quiet(
            bytes.fromhex("BF5500"),
            "GET: GetEimConfigurationData",
        )
        euicc_info2_summary = self._summarize_euicc_info2_response(
            self._last_snapshot_euicc_info2
        )
        eim_summary = self._summarize_eim_configuration_response(
            self._last_snapshot_eim_configuration_data
        )
        return euicc_info2_summary, eim_summary

    def _fetch_snapshot_retrieve_response_quiet(self, payload: bytes, log_name: str) -> bytes:
        try:
            return self._run_with_stdout_suppressed(
                self._send_store_data_with_logical_fallback,
                payload,
                log_name,
            )
        except Exception:
            return b""

    def _format_version_triplet(self, value: bytes) -> str:
        hex_text = value.hex().upper()
        if len(value) == 3:
            return f"v{value[0]}.{value[1]}.{value[2]} ({hex_text})"
        return hex_text

    def _summarize_euicc_info2_response(self, response: bytes) -> Dict[str, Any]:
        summary: Dict[str, Any] = {}
        if len(response) == 0:
            return summary
        parsed = self._parse_tlv_simple(response)
        root = self._first_bytes(parsed.get(0xBF22))
        if root is None:
            return summary
        root_parsed = self._parse_tlv_simple(root)
        profile_version = self._first_bytes(root_parsed.get(0x81))
        supported_version = self._first_bytes(root_parsed.get(0x82))
        firmware_version = self._first_bytes(root_parsed.get(0x83))
        ipa_mode = self._first_bytes(root_parsed.get(0x90))
        iot_specific_info = self._first_bytes(root_parsed.get(0xB4))
        if profile_version is not None:
            summary["profile_version"] = self._format_version_triplet(profile_version)
        if supported_version is not None:
            summary["supported_version"] = self._format_version_triplet(supported_version)
        if firmware_version is not None:
            summary["firmware_version"] = self._format_version_triplet(firmware_version)
        if ipa_mode is not None:
            if callable(decode_ipa_mode):
                summary["ipa_mode"] = decode_ipa_mode(ipa_mode)
            else:
                summary["ipa_mode"] = ipa_mode.hex().upper()
        summary["iot_specific_info"] = iot_specific_info is not None
        if iot_specific_info is not None:
            iot_parsed = self._parse_tlv_simple(iot_specific_info)
            summary["ecall_supported"] = 0x81 in iot_parsed
            summary["fallback_supported"] = 0x82 in iot_parsed
            summary["fallback_allowed_update_supported"] = 0x83 in iot_parsed
        else:
            summary["ecall_supported"] = False
            summary["fallback_supported"] = False
            summary["fallback_allowed_update_supported"] = False
        return summary

    def _summarize_eim_configuration_response(self, response: bytes) -> Dict[str, Any]:
        summary: Dict[str, Any] = {}
        if len(response) == 0 or self.orchestrator is None:
            return summary
        try:
            entries = self.orchestrator._decode_eim_configuration_entries(response)
        except Exception:
            return summary
        summary["entry_count"] = len(entries)
        if len(entries) == 0:
            return summary
        normalized_entries: List[Dict[str, str]] = []
        for index, entry in enumerate(entries, start=1):
            normalized_entries.append(
                {
                    "index": str(index),
                    "eim_fqdn": str(entry.get("eim_fqdn", "")).strip(),
                    "eim_id": str(entry.get("eim_id", "")).strip(),
                    "eim_id_type": str(entry.get("eim_id_type", "")).strip(),
                }
            )
        summary["entries"] = normalized_entries
        eim_fqdn, eim_id = self._resolve_primary_eim_identity(summary)
        if len(eim_fqdn) > 0:
            summary["eim_fqdn"] = eim_fqdn
        if len(eim_id) > 0:
            summary["eim_id"] = eim_id
        return summary

    def _resolve_primary_eim_identity(self, eim_summary: Dict[str, Any]) -> Tuple[str, str]:
        entries_value = eim_summary.get("entries", [])
        fallback_fqdn = str(eim_summary.get("eim_fqdn", "")).strip()
        fallback_id = str(eim_summary.get("eim_id", "")).strip()
        if not isinstance(entries_value, list):
            return fallback_fqdn, fallback_id
        if len(entries_value) == 0:
            return fallback_fqdn, fallback_id

        first_with_both: Optional[Tuple[str, str]] = None
        first_with_fqdn: Optional[Tuple[str, str]] = None
        first_with_id: Optional[Tuple[str, str]] = None
        for entry in entries_value:
            if not isinstance(entry, dict):
                continue
            fqdn = str(entry.get("eim_fqdn", "")).strip()
            eim_id = str(entry.get("eim_id", "")).strip()
            if len(fqdn) > 0 and len(eim_id) > 0:
                first_with_both = (fqdn, eim_id)
                break
            if len(fqdn) > 0 and first_with_fqdn is None:
                first_with_fqdn = (fqdn, eim_id)
            if len(eim_id) > 0 and first_with_id is None:
                first_with_id = (fqdn, eim_id)

        if first_with_both is not None:
            return first_with_both
        if first_with_fqdn is not None:
            resolved_fqdn, resolved_id = first_with_fqdn
            if len(resolved_id) == 0:
                resolved_id = fallback_id
            return resolved_fqdn, resolved_id
        if first_with_id is not None:
            resolved_fqdn, resolved_id = first_with_id
            if len(resolved_fqdn) == 0:
                resolved_fqdn = fallback_fqdn
            return resolved_fqdn, resolved_id
        return fallback_fqdn, fallback_id


    def _get_eid(self) -> str:
        # SGP.22 v3.1 §5.7.20 (SGP.32 v1.3 §5.9.19 for the IPA): the request
        # carries the mandatory tagList '5C 01 5A'; the bare 'BF3E00' form is
        # kept as a fallback for cards that accept it. A card may answer the
        # bare form under a success status word with a BF3E body that holds
        # no EID, so such an answer is a failed attempt and never the EID:
        # the value feeds the issuer inference, the device inventory and the
        # eIM poll metadata.
        errors: List[str] = []
        payload_attempts = [
            (_build_tlv(bytes.fromhex("BF3E"), _build_tlv(bytes.fromhex("5C"), bytes.fromhex("5A"))), "GET: EID"),
            (bytes.fromhex("BF3E00"), "GET: EID [BARE]"),
        ]
        for payload, log_name in payload_attempts:
            try:
                response = self._send_store_data_with_logical_fallback(payload, log_name)
            except Exception as error:
                errors.append(str(error))
                continue
            eid_value = self._eid_from_get_euicc_data_response(response)
            if eid_value is not None:
                from SCP11.eim_local.engine.detected import register_detected_eid

                register_detected_eid(eid_value.hex().upper(), "the eSIM Management console")
                return eid_value.hex().upper()
            errors.append(f"{log_name}: no EID in response {response.hex().upper() or '(empty)'}")
        if len(errors) > 0:
            print(f"{self._style.red}[!] Could not read EID: {'; '.join(errors)}{self._style.end}")
        return ""

    def _eid_from_get_euicc_data_response(self, response: bytes) -> Optional[bytes]:
        # SGP.22 v3.1 §5.7.20 GetEuiccDataResponse: BF3E { eidValue '5A' Octet16 }.
        root_value = self._first_bytes(self._parse_tlv_simple(response).get(0xBF3E))
        if root_value is None:
            return None
        eid_value = self._first_bytes(self._parse_tlv_simple(root_value).get(0x5A))
        if eid_value is None or len(eid_value) != 16:
            return None
        return eid_value

    def _get_configured_addresses_raw(self) -> bytes:
        try:
            payload = bytes.fromhex("BF3C00")
            response = self._send_store_data_with_logical_fallback(payload, "GET: EuiccConfiguredData")
            return response
        except Exception as error:
            print(f"{self._style.red}[!] Could not read EuiccConfiguredData: {error}{self._style.end}")
            return b""

    def _get_smdp_address(self) -> None:
        raw_data = self._get_configured_addresses_raw()
        decoded = self._decode_euicc_configured_data(raw_data)

        default_smdp = decoded.get("default_smdp", "")
        root_smds_primary = decoded.get("root_smds_primary", "")
        root_smds_additional = decoded.get("root_smds_additional", [])

        print(f"\n{self._style.bold}--- Card Configured Addresses ---{self._style.end}")
        if len(default_smdp) > 0:
            print(f"{self._style.green}[+] Default SM-DP+: {default_smdp}{self._style.end}")
        else:
            print("[*] Default SM-DP+: (not present)")

        if len(root_smds_primary) > 0:
            print(f"{self._style.green}[+] Root SM-DS: {root_smds_primary}{self._style.end}")
        else:
            print("[*] Root SM-DS: (not present)")

        if len(root_smds_additional) == 0:
            print("[*] Additional Root SM-DS: (none)")
        else:
            for index, value in enumerate(root_smds_additional, start=1):
                print(f"{self._style.green}[+] Additional Root SM-DS #{index}: {value}{self._style.end}")

        print(f"[*] Raw EuiccConfiguredData: {raw_data.hex().upper()}")

    def _print_configured_status(self) -> None:
        raw_data = self._get_configured_addresses_raw()
        self._print_configured_status_from_raw(raw_data)

    def _print_configured_status_from_raw(self, raw_data: bytes) -> None:
        decoded = self._decode_euicc_configured_data(raw_data)

        print(f"\n{self._style.bold}=== STATUS: EuiccConfiguredData ==={self._style.end}")
        print(f"Active FLOW target: {self.current_smdp_address}")
        print(f"Active ES9 base URL: {self.current_es9_base_url}")

        default_smdp = decoded.get("default_smdp", "")
        root_smds_primary = decoded.get("root_smds_primary", "")
        root_smds_additional = decoded.get("root_smds_additional", [])
        allowed_ci_pkids = decoded.get("allowed_ci_pkid", [])

        if len(default_smdp) > 0:
            print(f"SM-DP+ (default):       {default_smdp}")
        else:
            print("SM-DP+ (default):       (not present)")

        if len(root_smds_primary) > 0:
            print(f"SM-DS (root):           {root_smds_primary}")
        else:
            print("SM-DS (root):           (not present)")

        if len(root_smds_additional) == 0:
            print("SM-DS (additional):     (none)")
        else:
            for index, value in enumerate(root_smds_additional, start=1):
                print(f"SM-DS (additional #{index}): {value}")

        if len(allowed_ci_pkids) == 0:
            print("Allowed CI PKID values: (none)")
        else:
            for index, value in enumerate(allowed_ci_pkids, start=1):
                print(f"Allowed CI PKID #{index}: {value}")

        print(f"Raw EuiccConfiguredData: {raw_data.hex().upper()}")

    def _set_smdp_address(self, address: str) -> None:
        address_text = address.strip()
        if len(address_text) == 0:
            print("[!] Usage: SET-SMDP <fqdn-or-address>")
            return

        try:
            encoded_address = address_text.encode("utf-8")
            inner = _build_tlv(bytes.fromhex("80"), encoded_address)
            payload = _build_tlv(bytes.fromhex("BF3F"), inner)
            # ES10 runs on the ISD-R's logical channel; a basic-channel STORE DATA reaches the
            # application selected there and a card answers '6D00'.
            response = self._send_store_data_with_logical_fallback(payload, "SET: Default SM-DP+ Address")
            print(
                f"{self._style.green}[+] Default SM-DP+ APDU response: "
                f"{response.hex().upper()}{self._style.end}"
            )
            verified_raw = self._get_configured_addresses_raw()
            verified = self._decode_euicc_configured_data(verified_raw)
            card_default_smdp = str(verified.get("default_smdp", "")).strip()
            if len(card_default_smdp) == 0:
                self.current_smdp_address = address_text
                self._persist_inventory_profile()
                print(
                    f"{self._style.yellow}[*] Could not verify updated card SM-DP+ value. "
                    f"Active target kept as requested: {self.current_smdp_address}{self._style.end}"
                )
                return
            self.current_smdp_address = card_default_smdp
            self._persist_inventory_profile()
            if card_default_smdp == address_text:
                print(
                    f"{self._style.green}[+] Card default SM-DP+ verified as: "
                    f"{self.current_smdp_address}{self._style.end}"
                )
                return
            print(
                f"{self._style.yellow}[*] Card default SM-DP+ remains: "
                f"{card_default_smdp}{self._style.end}"
            )
            print(
                f"{self._style.yellow}[*] Requested value was not persisted on card: "
                f"{address_text}{self._style.end}"
            )
        except Exception as error:
            print(f"{self._style.red}[!] Failed to set SM-DP+ address: {error}{self._style.end}")

    def _print_es9_base_url(self) -> None:
        print(f"[*] Active ES9 base URL: {self.current_es9_base_url}")
        tls_mode = "ON"
        if self.current_es9_verify_tls is False:
            tls_mode = "OFF"
        print(f"[*] ES9 TLS verify: {tls_mode}")
        ca_path = self.current_es9_ca_bundle_path
        if len(ca_path.strip()) == 0:
            ca_path = "(system trust store)"
        print(f"[*] ES9 CA bundle: {ca_path}")
        if self._is_placeholder_es9_url(self.current_es9_base_url):
            print(f"{self._style.yellow}[*] Warning: ES9 base URL still points to placeholder host.{self._style.end}")

    def _print_es9_cert_info(self) -> None:
        parsed = urlparse(self.current_es9_base_url)
        hostname = parsed.hostname
        port = parsed.port
        if port is None:
            if parsed.scheme.lower() == "https":
                port = 443
            else:
                port = 80

        if hostname is None or len(hostname.strip()) == 0:
            print(f"{self._style.red}[!] Invalid ES9 URL: {self.current_es9_base_url}{self._style.end}")
            return

        print(f"\n{self._style.bold}=== ES9 TLS Certificate Info ==={self._style.end}")
        print(f"Endpoint: {hostname}:{port}")
        print(f"URL:      {self.current_es9_base_url}")

        verify_ok, verify_error = self._probe_es9_tls_verify(hostname, port)
        if verify_ok:
            print(f"{self._style.green}[+] TLS verify result: PASS{self._style.end}")
        else:
            print(f"{self._style.red}[-] TLS verify result: FAIL{self._style.end}")
            print(f"    Reason: {verify_error}")

        cert_der = self._fetch_server_leaf_certificate(hostname, port)
        if cert_der is None:
            print(f"{self._style.red}[!] Could not fetch server certificate details.{self._style.end}")
            return

        cert_dict = self._decode_leaf_certificate_dict(hostname, port)
        fingerprint = hashlib.sha256(cert_der).hexdigest().upper()
        print(f"Leaf SHA256: {fingerprint}")

        if cert_dict is None:
            print("[*] Leaf certificate parsed in binary form only.")
            return

        subject = cert_dict.get("subject")
        issuer = cert_dict.get("issuer")
        not_before = cert_dict.get("notBefore", "")
        not_after = cert_dict.get("notAfter", "")
        san = cert_dict.get("subjectAltName", [])

        print(f"Subject:    {self._format_x509_name(subject)}")
        print(f"Issuer:     {self._format_x509_name(issuer)}")
        if len(not_before) > 0:
            print(f"Not Before: {not_before}")
        if len(not_after) > 0:
            print(f"Not After:  {not_after}")

        dns_names: List[str] = []
        for entry in san:
            if isinstance(entry, tuple) and len(entry) == 2:
                if str(entry[0]).upper() == "DNS":
                    dns_names.append(str(entry[1]))
        if len(dns_names) > 0:
            joined = ", ".join(dns_names[:8])
            print(f"SAN DNS:    {joined}")

    def _probe_es9_tls_verify(self, hostname: str, port: int) -> Tuple[bool, str]:
        context = ssl.create_default_context()
        if len(self.current_es9_ca_bundle_path.strip()) > 0:
            try:
                context = ssl.create_default_context(cafile=self.current_es9_ca_bundle_path)
            except Exception as error:
                return False, f"invalid CA bundle ({error})"

        try:
            with socket.create_connection((hostname, port), timeout=8) as tcp_socket:
                with context.wrap_socket(tcp_socket, server_hostname=hostname):
                    pass
        except Exception as error:
            return False, str(error)
        return True, ""

    def _fetch_server_leaf_certificate(self, hostname: str, port: int) -> Optional[bytes]:
        context = create_introspection_context(caller="SCP11.live.console/fetch_leaf")
        try:
            with socket.create_connection((hostname, port), timeout=8) as tcp_socket:
                with context.wrap_socket(tcp_socket, server_hostname=hostname) as tls_socket:
                    return tls_socket.getpeercert(binary_form=True)
        except Exception as error:
            print(f"{self._style.red}[!] TLS fetch failed: {error}{self._style.end}")
            return None

    def _decode_leaf_certificate_dict(self, hostname: str, port: int) -> Optional[Dict[str, Any]]:
        context = create_introspection_context(caller="SCP11.live.console/decode_leaf")
        try:
            with socket.create_connection((hostname, port), timeout=8) as tcp_socket:
                with context.wrap_socket(tcp_socket, server_hostname=hostname) as tls_socket:
                    cert = tls_socket.getpeercert()
                    if isinstance(cert, dict):
                        return cert
                    return None
        except Exception:
            return None

    def _format_x509_name(self, value: Any) -> str:
        if value is None:
            return ""
        if isinstance(value, tuple) is False:
            return str(value)
        parts: List[str] = []
        for item in value:
            if isinstance(item, tuple) is False:
                continue
            for pair in item:
                if isinstance(pair, tuple) and len(pair) == 2:
                    parts.append(f"{pair[0]}={pair[1]}")
        return ", ".join(parts)

    def _set_es9_base_url(self, base_url: str, source: str) -> bool:
        normalized = base_url.strip().rstrip("/")
        if len(normalized) == 0:
            print("[!] ES9 base URL cannot be empty.")
            return False

        provider = self.orchestrator.profile_provider
        if hasattr(provider, "set_base_url") is False:
            print(
                f"{self._style.yellow}[*] Active provider does not support runtime ES9 URL updates.{self._style.end}"
            )
            print(f"[*] Requested ES9 base URL was: {normalized}")
            return False

        try:
            provider.set_base_url(normalized)
            self.current_es9_base_url = normalized
            if source == "manual":
                self._persist_inventory_profile()
            if source == "auto":
                print(
                    f"{self._style.green}[+] Auto-derived ES9 base URL from card SM-DP+: "
                    f"{normalized}{self._style.end}"
                )
            else:
                print(f"{self._style.green}[+] Active ES9 base URL set to: {normalized}{self._style.end}")
            if self._is_placeholder_es9_url(self.current_es9_base_url):
                print(f"{self._style.yellow}[*] Warning: placeholder ES9 host still configured.{self._style.end}")
            return True
        except Exception as error:
            print(f"{self._style.red}[!] Failed to set ES9 base URL: {error}{self._style.end}")
            return False

    def _set_es9_tls_verify(self, enabled: bool) -> bool:
        provider = self.orchestrator.profile_provider
        if hasattr(provider, "set_verify_tls") is False:
            print(
                f"{self._style.yellow}[*] Active provider does not support ES9 TLS mode updates.{self._style.end}"
            )
            return False
        try:
            provider.set_verify_tls(enabled)
            self.current_es9_verify_tls = enabled
            self._persist_inventory_profile()
            mode = "ON"
            if enabled is False:
                mode = "OFF"
            print(f"{self._style.green}[+] ES9 TLS verification is now: {mode}{self._style.end}")
            return True
        except Exception as error:
            print(f"{self._style.red}[!] Failed to set ES9 TLS mode: {error}{self._style.end}")
            return False

    def _set_es9_ca_bundle_path(self, path: str) -> bool:
        provider = self.orchestrator.profile_provider
        if hasattr(provider, "set_ca_bundle_path") is False:
            print(
                f"{self._style.yellow}[*] Active provider does not support ES9 CA bundle updates.{self._style.end}"
            )
            return False
        try:
            provider.set_ca_bundle_path(path)
            self.current_es9_ca_bundle_path = path.strip()
            self._persist_inventory_profile()
            if len(self.current_es9_ca_bundle_path) == 0:
                print(f"{self._style.green}[+] ES9 CA bundle cleared (using system trust store).{self._style.end}")
            else:
                print(
                    f"{self._style.green}[+] ES9 CA bundle set to: "
                    f"{self.current_es9_ca_bundle_path}{self._style.end}"
                )
            return True
        except Exception as error:
            print(f"{self._style.red}[!] Failed to set ES9 CA bundle: {error}{self._style.end}")
            return False

    def _persist_es9_base_url(self, base_url: str) -> None:
        escaped_url = base_url.replace("\\", "\\\\").replace('"', '\\"')
        self._persist_config_line("ES9_BASE_URL: str =", f'"{escaped_url}"', "ES9_BASE_URL")

    def _persist_es9_verify_tls(self, enabled: bool) -> None:
        literal = "True"
        if enabled is False:
            literal = "False"
        self._persist_config_line("ES9_VERIFY_TLS: bool =", literal, "ES9_VERIFY_TLS")

    def _persist_es9_ca_bundle_path(self, path: str) -> None:
        escaped_path = path.replace("\\", "\\\\").replace('"', '\\"')
        self._persist_config_line("ES9_CA_BUNDLE_PATH: str =", f'"{escaped_path}"', "ES9_CA_BUNDLE_PATH")

    def _inventory_payload(self) -> Dict[str, Any]:
        return {
            "smdp_address": self.current_smdp_address,
            "es9_base_url": self.current_es9_base_url,
            "es9_verify_tls": bool(self.current_es9_verify_tls),
            "es9_ca_bundle_path": self.current_es9_ca_bundle_path,
        }

    def _apply_inventory_profile(self, profile: Dict[str, Any]) -> Tuple[bool, bool]:
        provider = self.orchestrator.profile_provider
        target_loaded = False
        es9_loaded = False

        stored_target = str(profile.get("smdp_address", "")).strip()
        if len(stored_target) > 0:
            self.current_smdp_address = stored_target
            target_loaded = True

        stored_url = str(profile.get("es9_base_url", "")).strip().rstrip("/")
        if len(stored_url) > 0:
            self.current_es9_base_url = stored_url
            if hasattr(provider, "set_base_url"):
                try:
                    provider.set_base_url(stored_url)
                except Exception:
                    pass
            es9_loaded = True

        if "es9_verify_tls" in profile:
            stored_verify_tls = bool(profile.get("es9_verify_tls"))
            self.current_es9_verify_tls = stored_verify_tls
            if hasattr(provider, "set_verify_tls"):
                try:
                    provider.set_verify_tls(stored_verify_tls)
                except Exception:
                    pass

        if "es9_ca_bundle_path" in profile:
            stored_ca_bundle_path = str(profile.get("es9_ca_bundle_path", "")).strip()
            self.current_es9_ca_bundle_path = stored_ca_bundle_path
            if hasattr(provider, "set_ca_bundle_path"):
                try:
                    provider.set_ca_bundle_path(stored_ca_bundle_path)
                except Exception:
                    pass

        return target_loaded, es9_loaded

    def _persist_inventory_profile(self) -> None:
        if len(self.current_eid) == 0:
            return
        self._inventory.replace(self.current_eid, self._inventory_payload())

    def _apply_module_state_profile(self) -> None:
        try:
            payload = self._inventory.store.get_module_state(self.MODULE_STATE_NAME)
        except Exception:
            return
        if isinstance(payload, dict) is False or len(payload) == 0:
            return
        self._apply_inventory_profile(payload)

    def _persist_config_line(self, key_prefix: str, literal_value: str, human_key: str) -> None:
        if len(self.current_eid) > 0:
            self._persist_inventory_profile()
            print(
                f"{self._style.green}[+] Persisted {human_key} in SCP11 inventory "
                f"for EID {self.current_eid}{self._style.end}"
            )
            return
        _ = key_prefix
        _ = literal_value
        try:
            self._inventory.store.replace_module_state(
                self.MODULE_STATE_NAME,
                self._inventory_payload(),
            )
        except Exception as error:
            print(f"{self._style.red}[!] Failed writing SCP11 runtime state: {error}{self._style.end}")
            return

        print(f"{self._style.green}[+] Persisted {human_key} in SCP11 runtime state{self._style.end}")

    def _apply_es9_autoderive_from_card(self, card_default_smdp: str) -> None:
        if self._is_placeholder_es9_url(self.current_es9_base_url) is False:
            return
        if len(card_default_smdp.strip()) == 0:
            return

        derived_url = self._as_https_url(card_default_smdp)
        if len(derived_url) == 0:
            return

        set_ok = self._set_es9_base_url(derived_url, source="auto")
        if set_ok:
            self._es9_auto_derived = True

    def _warn_es9_placeholder_without_card_default(self) -> None:
        return

    def _print_profiles(self) -> None:
        rows = self._fetch_profiles()
        self._print_profiles_table(rows, title="Profiles on Card")

    def _fetch_profiles(self) -> List[ProfileRow]:
        try:
            response = self._fetch_profiles_raw()
            rows = self._decode_profiles(response)
            return rows
        except Exception as error:
            print(f"{self._style.red}[!] Failed to list profiles: {error}{self._style.end}")
            return []

    def _fetch_profiles_raw(self) -> bytes:
        tag_list = PROFILE_INFO_TAG_LIST
        if _on_esim_port(getattr(self, "apdu_channel", None)):
            # enabledOnEsimPort is not in the default set (SGP.22 v3.1 §5.7.15); asked for under MEP only.
            tag_list = tag_list + bytes.fromhex("9F24")
        tagged = _build_tlv(
            bytes.fromhex("BF2D"),
            _build_tlv(bytes.fromhex("5C"), tag_list),
        )
        try:
            response = self._send_store_data_with_logical_fallback(
                tagged,
                "GET: ProfilesInfo [TAGGED]",
            )
            self._profile_info_tag_list_honoured = True
            return response
        except Exception as error:
            # SGP.22 v3.1 §5.7.15 lets an eUICC reject a tag list it does not
            # support. Re-ask for the default set so the listing still renders,
            # and record that the tag-gated members were never on offer.
            self._profile_info_tag_list_honoured = False
            print(f"[*] ProfilesInfo tag list refused ({error}); re-reading the default set.")
            return self._send_store_data_with_logical_fallback(
                bytes.fromhex("BF2D00"),
                "GET: ProfilesInfo",
            )

    def _print_profiles_table(self, rows: List[ProfileRow], title: str) -> None:
        print(f"\n{title}:")
        if len(rows) == 0:
            print("[*] No profile metadata decoded from response.")
            return

        with_ports = any(row.esim_port is not None for row in rows)
        print(
            ("Port " if with_ports else "")
            + "State     Class  FB  FBA ICCID                 Nickname                  "
            "AID / Alias"
        )
        print("-" * 120)
        for row in rows:
            port_display = ""
            if with_ports:
                port_display = f"{row.esim_port if row.esim_port is not None else '-':<4} "
            aid_alias = self._resolve_display_alias_for_aid(row.aid)
            aid_display = row.aid
            if aid_alias is not None:
                aid_display = f"{row.aid} ({aid_alias})"
            if row.fallback is None:
                fallback_display = "?"
            elif row.fallback:
                fallback_display = "yes"
            else:
                fallback_display = "-"
            if row.fallback_allowed is None:
                allowed_display = "?"
            elif row.fallback_allowed:
                allowed_display = "yes"
            else:
                allowed_display = "no"
            print(
                f"{port_display}{self._format_profile_state(row.state, 9)} {row.profile_class:<6} "
                f"{fallback_display:<3} {allowed_display:<3} {row.iccid:<20} "
                f"{row.nickname[:24]:<24} {aid_display[:44]}"
            )

    def _run_full_flow(self, matching_id: str) -> None:
        effective_matching_id = matching_id.strip()
        try:
            print(f"[*] Active Flow Target: {self.current_smdp_address}")
            print(f"[*] Active ES9 Base URL: {self.current_es9_base_url}")
            self.orchestrator.run_flow(
                matching_id=effective_matching_id,
                smdp_address=self.current_smdp_address,
            )
        except Exception as error:
            print(f"{self._style.red}[!] FLOW failed: {error}{self._style.end}")

    def _verify_scp11_authentication(self, matching_id: str) -> None:
        print(f"\n{self._style.bold}=== VERIFY-SCP11 ==={self._style.end}")
        checks: List[Tuple[str, bool, str]] = []

        connect_ok = False
        credentials_ok = False
        challenge_ok = False
        authenticate_ok = False
        transaction_ok = False
        signature_ok = False

        try:
            self.orchestrator._phase_connect()
            self.orchestrator._bootstrap_es10b_logical_channel()
            connect_ok = True
            checks.append(("Connect / select ISD-R", True, "ok"))
        except Exception as error:
            checks.append(("Connect / select ISD-R", False, str(error)))

        auth_seed: Optional[Dict[str, Any]] = None
        if connect_ok:
            try:
                self.orchestrator._phase_load_credentials()
                credentials_ok = True
                checks.append(("Load SCP11 credentials", True, "ok"))
            except Exception as error:
                checks.append(("Load SCP11 credentials", False, str(error)))

        if connect_ok and credentials_ok:
            try:
                auth_seed = self.orchestrator._phase_authentication_seed(
                    matching_id=matching_id,
                    smdp_address=self.current_smdp_address,
                )
                challenge_len = len(self.orchestrator.state.card_challenge)
                challenge_ok = challenge_len == 16
                if challenge_ok:
                    checks.append(("Get eUICC challenge", True, f"len={challenge_len}"))
                else:
                    checks.append(("Get eUICC challenge", False, f"unexpected len={challenge_len}"))
            except Exception as error:
                checks.append(("Get eUICC challenge", False, str(error)))

        if connect_ok and credentials_ok and challenge_ok and auth_seed is not None:
            try:
                self.orchestrator._phase_authenticate_server(auth_seed, matching_id=matching_id)
                authenticate_ok = True
                checks.append(("AuthenticateServer exchange", True, "ok"))
            except Exception as error:
                checks.append(("AuthenticateServer exchange", False, str(error)))

        if authenticate_ok:
            transaction_ok = len(self.orchestrator.state.transaction_id) > 0
            signature_ok = len(self.orchestrator.state.euicc_signature1) > 0
            checks.append(
                (
                    "Transaction ID captured",
                    transaction_ok,
                    self.orchestrator.state.transaction_id.hex().upper() if transaction_ok else "missing",
                )
            )
            checks.append(
                (
                    "euiccSignature1 captured",
                    signature_ok,
                    f"len={len(self.orchestrator.state.euicc_signature1)}" if signature_ok else "missing",
                )
            )

        print("Check                                Result   Details")
        print("-" * 72)
        for title, passed, details in checks:
            status = "PASS"
            status_color = self._style.green
            if passed is False:
                status = "FAIL"
                status_color = self._style.red
            print(
                f"{title:<36} {status_color}{status:<6}{self._style.end} "
                f"{details}"
            )

        overall = connect_ok and credentials_ok and challenge_ok and authenticate_ok and transaction_ok and signature_ok
        if overall:
            print(f"{self._style.green}[+] VERIFY-SCP11: PASS (authenticated SCP11 path confirmed){self._style.end}")
            return
        print(f"{self._style.red}[-] VERIFY-SCP11: FAIL (see failed checkpoints above){self._style.end}")

    def _download_activation_code(self, activation_code: str) -> None:
        code = activation_code.strip()
        if len(code) == 0:
            print("[!] Usage: DOWNLOAD-AC <activation_code>")
            return

        parsed = self._parse_activation_code(code)
        if parsed is None:
            print("[!] Invalid activation code format.")
            print("[*] Expected format includes '$' and at least server+matchingId parts.")
            return

        server_address, matching_id = parsed
        print(f"[*] Parsed activation code server: {server_address}")
        print(f"[*] Parsed activation code matchingId: {matching_id}")
        self.current_smdp_address = server_address
        derived_es9_base_url = self._as_https_url(server_address)
        if len(derived_es9_base_url) > 0:
            set_ok = self._set_es9_base_url(derived_es9_base_url, source="activation")
            if set_ok is False:
                print(
                    f"{self._style.red}[!] Could not switch ES9 base URL to activation code target: "
                    f"{derived_es9_base_url}{self._style.end}"
                )
                return
        self._run_full_flow(matching_id)

    def _run_retrieve_command(
        self,
        title: str,
        payload: bytes,
        root_tag: Optional[int],
    ) -> Optional[bytes]:
        try:
            response = self._send_store_data_with_logical_fallback(payload, f"GET: {title}")
        except Exception as error:
            print(f"{self._style.red}[!] {title} failed: {error}{self._style.end}")
            return None

        self._print_retrieve_command_response(title, response, root_tag)
        return response

    def _run_retrieve_command_quiet(self, title: str, payload: bytes, root_tag: Optional[int]) -> None:
        try:
            response = self._run_with_stdout_suppressed(
                self._send_store_data_with_logical_fallback,
                payload,
                f"GET: {title}",
            )
        except Exception as error:
            print(f"{self._style.red}[!] {title} failed: {error}{self._style.end}")
            return

        self._print_retrieve_command_response(title, response, root_tag)

    def _print_retrieve_command_response(
        self,
        title: str,
        response: bytes,
        root_tag: Optional[int],
    ) -> None:
        print(f"\n{self._style.bold}[+] {title}{self._style.end}")
        if len(response) == 0:
            print("    | (Empty)")
            return

        if title == "RetrieveNotificationsList":
            self._print_notifications_list_compact(response)
            return
        if title == "GetEuiccInfo1":
            self._print_euicc_info1_compact(response)
            return
        if title == "GetEuiccInfo2":
            self._print_euicc_info2_compact(response)
            return
        if title == "GetRAT":
            self._print_rat_compact(response)
            return
        if title == "GetCerts":
            self._print_get_certs_compact(response)
            return
        if title == "GetEimConfigurationData":
            self._print_eim_configuration_compact(response)
            return

        self._print_tlv_tree_bytes(response, indent=1, parent_tag=root_tag)

    def _run_profile_state_command(
        self,
        identifier: str,
        func_tag: int,
        action_label: str,
        command_name: str,
    ) -> None:
        if len(identifier) == 0:
            print(f"[!] Usage: {command_name} <iccid-or-aid>")
            return

        resolved = self._resolve_profile_target(identifier)
        if resolved is None:
            print(f"{self._style.red}[!] Could not resolve profile: {identifier}{self._style.end}")
            print("[*] Run LIST and use ICCID or AID from output.")
            return

        target_metadata = self._find_profile_metadata(identifier)
        if func_tag == self.TAG_ENABLE_PROFILE:
            self._run_enable_profile_state_command(resolved, target_metadata)
            return
        if func_tag == self.TAG_DISABLE_PROFILE:
            self._run_disable_profile_state_command(resolved, target_metadata)
            return
        if func_tag == self.TAG_DELETE_PROFILE:
            self._run_delete_profile_state_command(resolved, target_metadata)
            return
        self._execute_profile_state_command(resolved, func_tag, action_label)

    def _execute_result_command(self, title: str, payload: bytes, result_outer_tag: int) -> bool:
        try:
            response = self._send_store_data_with_logical_fallback(payload, f"CMD: {title}")
        except Exception as error:
            print(f"{self._style.red}[!] {title} failed: {error}{self._style.end}")
            return False

        result_code = self._extract_result_code(response, result_outer_tag)
        should_trigger_sync = result_outer_tag != self.TAG_REMOVE_NOTIFICATION
        if result_code is None:
            print(f"{self._style.green}[+] {title}: success (no explicit result code).{self._style.end}")
            if len(response) > 0:
                print(f"[*] Raw response: {response.hex().upper()}")
            if should_trigger_sync:
                self._sync_notifications_after_success(response)
            return True

        if result_code == 0:
            print(f"{self._style.green}[+] {title}: success.{self._style.end}")
            if should_trigger_sync:
                self._sync_notifications_after_success(response)
            return True

        if result_outer_tag == self.TAG_REMOVE_NOTIFICATION:
            error_text = describe_sgp22_notification_sent_result(int(result_code))
            print(
                f"{self._style.red}[-] {title} failed, code 0x{result_code:02X}: "
                f"{error_text} [SGP.22 ES10b]{self._style.end}"
            )
            return False

        error_text = describe_sgp22_profile_state_result(int(result_code))
        print(
            f"{self._style.red}[-] {title} failed, code 0x{result_code:02X}: "
            f"{error_text} [SGP.22 ES10b]{self._style.end}"
        )
        return False

    def _execute_profile_state_command(
        self,
        resolved: Tuple[int, str],
        func_tag: int,
        action_label: str,
    ) -> bool:
        tag_type, value_hex = resolved
        target_type = "ICCID"
        if tag_type == self.TAG_AID:
            target_type = "AID"
        print(f"{self._style.cyan}[*] {action_label}: {target_type}={value_hex}{self._style.end}")
        try:
            self._prepare_esim_profile_state(resolved, func_tag)
        except (ValueError, RuntimeError) as error:
            print(f"{self._style.red}[!] {action_label}: {error}{self._style.end}")
            return False
        try:
            payload = self._build_profile_command_payload(func_tag, tag_type, value_hex)
            accepted = self._execute_result_command(
                title=action_label,
                payload=payload,
                result_outer_tag=func_tag,
            )
        finally:
            fields, self._esim_fields = self._esim_fields, None
        if accepted and (fields is not None or (func_tag == self.TAG_DELETE_PROFILE and self._esim_mode() is not None)):
            self._refresh_esim_ports()
        return accepted

    # -- eSIM Ports (yggdrasim_common/esim_ports.py) ----------------------------------

    esim_target_port: Optional[int] = None
    esim_refresh: Optional[bool] = None
    _esim_fields: Any = None

    def _esim_view(self) -> Any:
        from yggdrasim_common.esim_ports import port_view_of

        return port_view_of(getattr(getattr(self, "apdu_channel", None), "_conn", None))

    def _esim_mode(self) -> Optional[int]:
        """The agreed MEP mode of the card session under this console; None for SEP."""
        view = self._esim_view()
        if view is None or view.esim_session.lsi_usable() is False:
            return None
        return view.esim_session.config.mode

    def _prepare_esim_profile_state(self, resolved: Tuple[int, str], func_tag: int) -> None:
        """The fields of the mode, CAT where a REFRESH will arrive, the MEP-B move (SGP.22 v3.1 §3.2.1, §3.2.2)."""
        from yggdrasim_common.esim_ports import (
            ES10C_DISABLE,
            ES10C_ENABLE,
            MEP_B,
            IsdrView,
            es10c_port_fields,
        )

        self._esim_fields = None
        mode = self._esim_mode()
        if mode is None or func_tag not in (self.TAG_ENABLE_PROFILE, self.TAG_DISABLE_PROFILE):
            return
        view = self._esim_view()
        session = view.esim_session
        operation = ES10C_ENABLE if func_tag == self.TAG_ENABLE_PROFILE else ES10C_DISABLE
        target_port = self.esim_target_port
        if operation == ES10C_DISABLE:
            tag_type, value_hex = resolved
            target_port = None
            for entry in self._collect_profile_metadata():
                if tag_type == self.TAG_AID:
                    same = entry.aid.upper() == value_hex.upper()
                else:
                    same = self._encode_iccid_for_command(entry.iccid).upper() == value_hex.upper()
                if same:
                    target_port = entry.esim_port
                    break
        current = view.command_port if isinstance(view, IsdrView) else None
        cat_on_target = bool(
            target_port is not None and target_port in session.ports and session.ports[target_port].cat_initialised
        )
        fields = es10c_port_fields(
            mode, operation, target_port, self.esim_refresh, cat_on_target=cat_on_target, current_port=current
        )
        if mode == MEP_B and fields.command_port is not None and isinstance(view, IsdrView):
            view.move_to(fields.command_port)
        if fields.refresh:
            for port in fields.cat_ports:
                session.initialise_cat(port)
        self._esim_fields = fields

    def _refresh_esim_ports(self) -> None:
        """The card session's port list from GetProfilesInfo with '9F24' (SGP.22 v3.1 §5.7.15)."""
        view = self._esim_view()
        if view is None:
            return
        try:
            entries = self._collect_profile_metadata()
        except Exception as error:
            print(f"[*] eSIM ports: profile list not read again ({error}).")
            return
        listing = {
            int(entry.esim_port): (entry.iccid, entry.profile_name or entry.nickname)
            for entry in entries
            if entry.esim_port is not None and entry.state.upper() == "ENABLED"
        }
        view.esim_session.set_port_list(listing)

    def _run_enable_profile_state_command(
        self,
        resolved: Tuple[int, str],
        target_metadata: Optional[ProfileMetadataView],
    ) -> None:
        if target_metadata is None:
            self._execute_profile_state_command(resolved, self.TAG_ENABLE_PROFILE, "EnableProfile")
            return

        if target_metadata.state.upper() == "ENABLED":
            print(f"{self._style.green}[+] EnableProfile: target is already enabled.{self._style.end}")
            return

        profiles = self._collect_profile_metadata()
        active_profile = self._active_profile_for_enable(profiles, target_metadata)
        if active_profile is not None:
            if self._allow_auto_disable_for_enable(active_profile, target_metadata) is False:
                return
            print(
                f"{self._style.yellow}[*] EnableProfile: auto-disabling active profile "
                f"{self._describe_profile_metadata(active_profile)}.{self._style.end}"
            )
            if self._execute_profile_state_command(
                self._profile_metadata_to_resolved(active_profile),
                self.TAG_DISABLE_PROFILE,
                "DisableProfile",
            ) is False:
                return

        self._execute_profile_state_command(resolved, self.TAG_ENABLE_PROFILE, "EnableProfile")

    def _run_disable_profile_state_command(
        self,
        resolved: Tuple[int, str],
        target_metadata: Optional[ProfileMetadataView],
    ) -> None:
        if target_metadata is not None:
            if target_metadata.state.upper() != "ENABLED":
                print(f"{self._style.green}[+] DisableProfile: target is already disabled.{self._style.end}")
                return
        self._execute_profile_state_command(resolved, self.TAG_DISABLE_PROFILE, "DisableProfile")

    def _run_delete_profile_state_command(
        self,
        resolved: Tuple[int, str],
        target_metadata: Optional[ProfileMetadataView],
    ) -> None:
        # Harmonised contract (matches Local SMDP+ / Local eIM): if the
        # delete target is currently ENABLED we auto-disable it first
        # under the same PPR1 guard used by ENABLE-PROFILE. SGP.22
        # §5.7.18 forbids deleting an enabled profile, and silently
        # forcing the delete leaves the modem state ambiguous from the
        # operator's perspective. The auto-disable path is opt-out
        # only at the policy callback (``ppr1-disable-not-allowed``).
        if target_metadata is not None and target_metadata.state.upper() == "ENABLED":
            if self._allow_auto_disable_for_enable(target_metadata, target_metadata) is False:
                return
            print(
                f"{self._style.yellow}[*] DeleteProfile: auto-disabling enabled target "
                f"{self._describe_profile_metadata(target_metadata)} before delete.{self._style.end}"
            )
            if self._execute_profile_state_command(
                resolved,
                self.TAG_DISABLE_PROFILE,
                "DisableProfile",
            ) is False:
                print(
                    f"{self._style.red}[!] DeleteProfile: auto-disable failed; aborting delete "
                    "to avoid leaving the card in an inconsistent state."
                    f"{self._style.end}"
                )
                return

        self._execute_profile_state_command(resolved, self.TAG_DELETE_PROFILE, "DeleteProfile")

    def _run_enable_profile_sequence_for_metadata(self, target_metadata: ProfileMetadataView) -> bool:
        resolved = self._profile_metadata_to_resolved(target_metadata)
        if target_metadata.state.upper() == "ENABLED":
            print(
                f"{self._style.green}[+] EnableProfile: replacement target is already enabled "
                f"({self._describe_profile_metadata(target_metadata)}).{self._style.end}"
            )
            return True

        profiles = self._collect_profile_metadata()
        active_profile = self._active_profile_for_enable(profiles, target_metadata)
        if active_profile is not None:
            if self._allow_auto_disable_for_enable(active_profile, target_metadata) is False:
                return False
            print(
                f"{self._style.yellow}[*] EnableProfile: auto-disabling active profile "
                f"{self._describe_profile_metadata(active_profile)}.{self._style.end}"
            )
            if self._execute_profile_state_command(
                self._profile_metadata_to_resolved(active_profile),
                self.TAG_DISABLE_PROFILE,
                "DisableProfile",
            ) is False:
                return False
        return self._execute_profile_state_command(resolved, self.TAG_ENABLE_PROFILE, "EnableProfile")

    def _active_profile_for_enable(
        self, profiles: List[ProfileMetadataView], target_metadata: Optional[ProfileMetadataView]
    ) -> Optional[ProfileMetadataView]:
        """The profile an Enable disables first: any enabled one under SEP; under MEP only the
        Target Port's (SGP.22 v3.1 §5.7.16), none under MEP-A2 (the eUICC picks the port, §3.2.1 step 9)."""
        mode = self._esim_mode()
        if mode is None:
            return self._find_enabled_profile(profiles, exclude_profile=target_metadata)
        if mode == 0x02 or self.esim_target_port is None:
            return None
        from SCP11.shared.profile_actions import find_profile_on_port

        return find_profile_on_port(profiles, int(self.esim_target_port), exclude=target_metadata)

    def _allow_auto_disable_for_enable(
        self,
        active_profile: ProfileMetadataView,
        target_metadata: Optional[ProfileMetadataView],
    ) -> bool:
        if self._profile_disable_not_allowed(active_profile) is False:
            return True
        target_description = "requested target"
        if target_metadata is not None:
            target_description = self._describe_profile_metadata(target_metadata)
        print(
            f"{self._style.red}[!] EnableProfile: guarded mode refused to auto-disable active profile "
            f"{self._describe_profile_metadata(active_profile)} because its PPR advertises "
            f"ppr1-disable-not-allowed.{self._style.end}"
        )
        print(
            "    Use a rollback-enabled profile switch path, or move the active profile "
            f"away from {target_description} in the modem before retrying."
        )
        return False

    def _profile_disable_not_allowed(self, entry: Optional[ProfileMetadataView]) -> bool:
        if entry is None:
            return False
        decoded = self._decode_ppr_ids(str(getattr(entry, "profile_policy_rules_hex", "") or ""))
        return "ppr1-disable-not-allowed" in decoded

    def _find_enabled_profile(
        self,
        profiles: List[ProfileMetadataView],
        exclude_profile: Optional[ProfileMetadataView] = None,
    ) -> Optional[ProfileMetadataView]:
        for entry in profiles:
            if exclude_profile is not None:
                if self._profile_metadata_matches(entry, exclude_profile):
                    continue
            if entry.state.upper() == "ENABLED":
                return entry
        return None

    def _find_replacement_profile_for_delete(
        self,
        profiles: List[ProfileMetadataView],
        target_profile: ProfileMetadataView,
    ) -> Optional[ProfileMetadataView]:
        disabled_candidates = []
        enabled_candidates = []
        for entry in profiles:
            if self._profile_metadata_matches(entry, target_profile):
                continue
            if entry.state.upper() == "ENABLED":
                enabled_candidates.append(entry)
                continue
            disabled_candidates.append(entry)
        if len(enabled_candidates) > 0:
            return enabled_candidates[0]
        if len(disabled_candidates) == 0:
            return None
        disabled_candidates.sort(
            key=lambda entry: (
                self._profile_replacement_priority(entry),
                entry.iccid,
                entry.aid,
            )
        )
        return disabled_candidates[0]

    def _profile_replacement_priority(self, entry: ProfileMetadataView) -> int:
        class_rank = {"OPER": 0, "PROV": 1, "TEST": 2}
        return class_rank.get(entry.profile_class.upper(), 3)

    def _profile_metadata_to_resolved(self, entry: ProfileMetadataView) -> Tuple[int, str]:
        if len(entry.aid) > 0:
            return self.TAG_AID, entry.aid.upper()
        return self.TAG_ICCID, self._encode_iccid_for_command(entry.iccid)

    def _profile_metadata_matches(self, left: ProfileMetadataView, right: ProfileMetadataView) -> bool:
        left_aid = left.aid.strip().upper()
        right_aid = right.aid.strip().upper()
        if len(left_aid) > 0 and len(right_aid) > 0:
            return left_aid == right_aid
        return left.iccid.strip().upper() == right.iccid.strip().upper()

    def _describe_profile_metadata(self, entry: ProfileMetadataView) -> str:
        alias = self._resolve_alias_for_aid(entry.aid)
        if alias is not None:
            return f"{entry.iccid} ({alias})"
        if len(entry.iccid) > 0:
            return entry.iccid
        return entry.aid

    def _sync_notifications_after_success(self, response: bytes) -> None:
        self._notification_sync_attempted = True
        orchestrator = self.orchestrator
        if orchestrator is None:
            return
        sync_method = getattr(orchestrator, "_sync_pending_notifications", None)
        if callable(sync_method) is False:
            return
        try:
            sync_method(response)
        except Exception as error:
            print(f"{self._style.yellow}[*] Notification sync skipped ({error}).{self._style.end}")

    def _build_profile_command_payload(self, func_tag: int, tag_type: int, value_hex: str) -> bytes:
        value_bytes = bytes.fromhex(value_hex)
        id_tlv = _build_tlv(bytes([tag_type]), value_bytes)
        if func_tag == self.TAG_DELETE_PROFILE:
            return _build_tlv(func_tag.to_bytes(2, "big"), id_tlv)
        if self._esim_fields is not None:
            from yggdrasim_common.esim_ports import ES10C_DISABLE, ES10C_ENABLE, profile_state_request

            operation = ES10C_ENABLE if func_tag == self.TAG_ENABLE_PROFILE else ES10C_DISABLE
            return profile_state_request(operation, id_tlv, self._esim_fields)
        ctx_tlv = _build_tlv(bytes([self.TAG_CTX_0]), id_tlv)
        refresh_required_tlv = _build_tlv(bytes.fromhex("81"), bytes.fromhex("00"))
        inner = ctx_tlv + refresh_required_tlv
        return _build_tlv(func_tag.to_bytes(2, "big"), inner)

    def _build_remove_notification_payload(self, seq_value: int) -> bytes:
        seq_bytes = self._encode_positive_asn1_integer(seq_value)
        seq_tlv = _build_tlv(bytes.fromhex("80"), seq_bytes)
        return _build_tlv(self.TAG_REMOVE_NOTIFICATION.to_bytes(2, "big"), seq_tlv)

    @staticmethod
    def _encode_positive_asn1_integer(value: int) -> bytes:
        if value < 0:
            raise ValueError("ASN.1 INTEGER value must be non-negative.")
        byte_length = max(1, (value.bit_length() + 7) // 8)
        encoded = value.to_bytes(byte_length, "big")
        if encoded[0] & 0x80:
            return b"\x00" + encoded
        return encoded

    def _fetch_notifications_list_response(self) -> Optional[bytes]:
        try:
            return self._send_store_data_with_logical_fallback(
                bytes.fromhex("BF2B00"),
                "GET: RetrieveNotificationsList",
            )
        except Exception as error:
            print(f"{self._style.red}[!] RetrieveNotificationsList failed: {error}{self._style.end}")
            return None

    def _get_notification_count(self) -> int:
        response = self._fetch_notifications_list_response()
        if response is None:
            return 0
        return len(self._extract_notification_sequence_values(response))

    def _extract_notification_sequence_values(self, response: bytes) -> List[int]:
        parsed = self._parse_tlv_simple(response)
        root_bytes = self._first_bytes(parsed.get(0xBF2B))
        if root_bytes is None:
            return []

        seq_values: List[int] = []
        for value in self._find_tlv_values_recursive(root_bytes, 0xBF2F):
            entry = self._parse_tlv_simple(value)
            seq_bytes = self._first_bytes(entry.get(0x80))
            if seq_bytes is None:
                continue
            seq_values.append(int.from_bytes(seq_bytes, "big"))
        return seq_values

    def _find_tlv_values_recursive(self, data: bytes, wanted_tag: int) -> List[bytes]:
        matches: List[bytes] = []
        nodes = self._parse_tlv_nodes(data)
        # Only constructed values hold TLVs; a primitive value such as a
        # signature can look like TLVs by accident (X.690 8.1.2.5). The one
        # primitive searched is an OCTET STRING whose whole value is a TLV
        # run, the wrapper some lab eUICCs put around the notification list.
        for tag, value, constructed in nodes:
            if tag == wanted_tag:
                matches.append(value)
            if constructed or (tag == 0x04 and self._is_complete_tlv_run(value)):
                matches.extend(self._find_tlv_values_recursive(value, wanted_tag))
        return matches

    def _is_complete_tlv_run(self, data: bytes) -> bool:
        index = 0
        count = 0
        while index < len(data):
            _, index_after_tag, _ = self._read_tag(data, index)
            if index_after_tag <= index:
                return False
            length, length_size = self._decode_length(data, index_after_tag)
            if length_size == 0:
                return False
            index = index_after_tag + length_size + length
            count += 1
        return index == len(data) and count > 0

    def _clear_notifications_internal(self, quiet: bool = False) -> int:
        removed_count = 0
        pass_index = 1
        max_passes = 32
        while pass_index <= max_passes:
            response = self._fetch_notifications_list_response()
            if response is None:
                if quiet is False:
                    if removed_count == 0:
                        print(f"{self._style.red}[!] ClearNotifications: failed to retrieve notification list.{self._style.end}")
                    else:
                        print(
                            f"{self._style.yellow}[*] ClearNotifications: stopped after removing "
                            f"{removed_count} notification(s) because the list could not be refreshed.{self._style.end}"
                        )
                return removed_count

            seq_values = self._extract_notification_sequence_values(response)
            if len(seq_values) == 0:
                if quiet is False:
                    if removed_count == 0:
                        print(f"{self._style.green}[+] ClearNotifications: notification list is already empty.{self._style.end}")
                    else:
                        print(f"{self._style.green}[+] ClearNotifications: removed {removed_count} notification(s).{self._style.end}")
                elif removed_count > 0:
                    print(f"{self._style.cyan}[*] Auto-cleared {removed_count} notification(s).{self._style.end}")
                return removed_count

            if quiet is False:
                print(
                    f"{self._style.cyan}[*] ClearNotifications: pass {pass_index} removing "
                    f"{len(seq_values)} notification(s): {', '.join(str(value) for value in seq_values)}{self._style.end}"
                )
            removed_this_pass = 0
            for seq_value in seq_values:
                payload = self._build_remove_notification_payload(seq_value)
                remove_ok = self._execute_result_command(
                    title=f"RemoveNotificationFromList seq={seq_value}",
                    payload=payload,
                    result_outer_tag=self.TAG_REMOVE_NOTIFICATION,
                )
                if remove_ok:
                    removed_count += 1
                    removed_this_pass += 1
            if removed_this_pass == 0:
                if quiet is False:
                    print(
                        f"{self._style.red}[!] ClearNotifications: no notifications were removed on pass "
                        f"{pass_index}.{self._style.end}"
                    )
                return removed_count
            pass_index += 1

        if quiet is False:
            print(
                f"{self._style.yellow}[*] ClearNotifications: reached pass limit after removing "
                f"{removed_count} notification(s).{self._style.end}"
            )
        elif removed_count > 0:
            print(f"{self._style.cyan}[*] Auto-cleared {removed_count} notification(s).{self._style.end}")
        return removed_count

    def _extract_result_code(self, response: bytes, result_outer_tag: int) -> Optional[int]:
        if len(response) == 0:
            return None

        parsed = self._parse_tlv_simple(response)
        outer_payload = b""
        if result_outer_tag in parsed:
            value = parsed[result_outer_tag]
            if isinstance(value, bytes):
                outer_payload = value
            elif isinstance(value, list):
                if len(value) > 0 and isinstance(value[0], bytes):
                    outer_payload = value[0]

        if len(outer_payload) == 0:
            if self.TAG_RESULT not in parsed:
                return None
            direct_value = parsed[self.TAG_RESULT]
            if isinstance(direct_value, bytes):
                return int.from_bytes(direct_value, "big")
            return None

        outer_parsed = self._parse_tlv_simple(outer_payload)
        if self.TAG_RESULT not in outer_parsed:
            return None
        result_value = outer_parsed[self.TAG_RESULT]
        if isinstance(result_value, bytes):
            return int.from_bytes(result_value, "big")
        if isinstance(result_value, list):
            if len(result_value) > 0 and isinstance(result_value[0], bytes):
                return int.from_bytes(result_value[0], "big")
        return None

    def _resolve_profile_target(self, identifier: str) -> Optional[Tuple[int, str]]:
        return resolve_profile_target_identifier(
            identifier,
            tag_aid=self.TAG_AID,
            tag_iccid=self.TAG_ICCID,
            resolve_aid_from_alias=self._resolve_aid_from_alias,
            is_hex=self._is_hex,
            extract_decimal_iccid=self._extract_decimal_iccid,
            encode_iccid_for_command=self._encode_iccid_for_command,
            fetch_profiles=self._fetch_profiles,
        )

    def _resolve_aid_from_alias(self, alias: str) -> Optional[str]:
        if alias in self._aid_registry:
            return self._aid_registry[alias]
        return None

    def _resolve_alias_for_aid(self, aid_hex: str) -> Optional[str]:
        target = aid_hex.strip().upper()
        for alias, aid_value in self._aid_registry.items():
            if aid_value == target:
                return alias
        return None

    def _resolve_display_alias_for_aid(self, aid_hex: str) -> Optional[str]:
        alias = self._resolve_alias_for_aid(aid_hex)
        if alias is not None:
            return alias
        target = aid_hex.strip().upper()
        if target == "A0000005591010FFFFFFFF8900000100":
            return "ISD-R"
        if target == "A0000005591010FFFFFFFF8900000200":
            return "ECASD"
        if target.startswith("A0000005591010FFFFFFFF89"):
            return "ISD-P"
        return None

    def _print_aid_registry(self) -> None:
        print(f"\n{self._style.bold}--- Admin AID Registry ---{self._style.end}")
        if len(self._aid_registry) == 0:
            print("[*] No aliases loaded.")
            return
        for alias, aid in sorted(self._aid_registry.items()):
            print(f"{alias:<12} {aid}")

    def _load_aid_registry(self) -> Dict[str, str]:
        registry: Dict[str, str] = {}
        path = self.DEFAULT_AID_REGISTRY_PATH
        if os.path.exists(path) is False:
            return registry

        try:
            with open(path, "r", encoding="utf-8") as aid_file:
                for line in aid_file:
                    clean_line = line.split("#", 1)[0].strip()
                    if len(clean_line) == 0:
                        continue
                    if ":" not in clean_line:
                        continue

                    left, right = clean_line.split(":", 1)
                    alias = left.strip().upper()
                    aid_hex = right.strip().upper()
                    if len(alias) == 0:
                        continue
                    if self._is_hex(aid_hex) is False:
                        continue
                    registry[alias] = aid_hex
        except Exception as error:
            print(f"{self._style.red}[!] Failed to load shared AID registry: {error}{self._style.end}")
        return registry

    def _extract_decimal_iccid(self, value: str) -> Optional[str]:
        digits = ""
        for char in value:
            if char.isdigit():
                digits += char
                continue
            return None
        # EF_ICCID holds at most twenty digits (ETSI TS 102 221 v18.4 13.2).
        if len(digits) < 18 or len(digits) > 20:
            return None
        return digits

    def _encode_iccid_for_command(self, iccid_digits: str) -> str:
        padded = iccid_digits
        if len(padded) % 2 != 0:
            padded += "F"

        output = ""
        index = 0
        while index < len(padded):
            first = padded[index]
            second = padded[index + 1]
            output += second + first
            index += 2
        return output

    def _parse_integer_value(self, text: str) -> Optional[int]:
        raw = text.strip().lower()
        if len(raw) == 0:
            return None

        try:
            if raw.startswith("0x"):
                return int(raw, 16)
            return int(raw, 10)
        except ValueError:
            return None

    def _is_hex(self, value: str) -> bool:
        if len(value) == 0:
            return False
        if len(value) % 2 != 0:
            return False
        try:
            bytes.fromhex(value)
        except ValueError:
            return False
        return True

    def _print_tlv_tree_bytes(self, data: bytes, indent: int, parent_tag: Optional[int]) -> None:
        if indent > 6:
            print(f"{'    ' * indent}| ...")
            return
        nodes = self._parse_tlv_nodes(data)
        if len(nodes) == 0:
            print(f"{'    ' * indent}| {data.hex().upper()}")
            return

        for tag, value, is_constructed in nodes:
            label = self._resolve_tag_name(tag, parent_tag)
            prefix = "    " * indent
            if is_constructed:
                print(f"{prefix}| {self._style.cyan}{label}{self._style.end}")
                self._print_tlv_tree_bytes(value, indent + 1, tag)
                continue

            display = self._decode_scalar_value(tag, value)
            print(f"{prefix}| {self._style.cyan}{label:<24}{self._style.end}: {display}")

    def _parse_tlv_nodes(self, data: bytes) -> List[Tuple[int, bytes, bool]]:
        nodes: List[Tuple[int, bytes, bool]] = []
        index = 0
        while index < len(data):
            tag, index_after_tag, constructed = self._read_tag(data, index)
            if index_after_tag <= index:
                break
            length, length_size = self._decode_length(data, index_after_tag)
            if length_size == 0:
                break
            value_start = index_after_tag + length_size
            value_end = value_start + length
            if value_end > len(data):
                break
            value = data[value_start:value_end]
            nodes.append((tag, value, constructed))
            index = value_end
        return nodes

    def _read_tag(self, data: bytes, offset: int) -> Tuple[int, int, bool]:
        if offset >= len(data):
            return 0, offset, False
        first = data[offset]
        tag_value = first
        index = offset + 1
        constructed = (first & 0x20) != 0

        if (first & 0x1F) == 0x1F:
            while index < len(data):
                octet = data[index]
                tag_value = (tag_value << 8) | octet
                index += 1
                if (octet & 0x80) == 0:
                    break
        return tag_value, index, constructed

    def _decode_scalar_value(self, tag: int, value: bytes) -> str:
        ascii_safe = True
        for byte in value:
            if byte < 0x20 or byte > 0x7E:
                ascii_safe = False
                break

        if ascii_safe:
            text = value.decode("ascii", "ignore").strip()
            if len(text) > 0:
                return text

        if tag in [0x80, 0x81, 0x82]:
            return self._decode_text_or_hex(value)
        return self._short_display_hex(value.hex().upper())

    def _resolve_tag_name(self, tag: int, parent_tag: Optional[int]) -> str:
        if parent_tag == 0xBF3C:
            if tag == 0x80:
                return "SM-DP+ Address"
            if tag == 0x81:
                return "Root SM-DS Address"
            if tag == 0x82:
                return "Additional Root SM-DS"
            if tag == 0xA2:
                return "Additional Root SM-DS List"
            if tag == 0x83:
                return "Allowed CI PKID"
            if tag == 0x84:
                return "CI List"
            if tag == 0xA4:
                return "CI List"

        if parent_tag == 0xBF2B:
            if tag == 0xA0:
                return "Notification List"
            if tag == 0x81:
                return "Notifications List Error"
            if tag == 0xA2:
                return "eUICC Package Result List"

        if parent_tag == 0xBF55:
            if tag == 0xA0:
                return "eIM Configuration Data List"

        known: Dict[int, str] = {
            0x5A: "EID/ICCID",
            0x4F: "AID",
            0xBF20: "EuiccInfo1",
            0xBF22: "EuiccInfo2",
            0xBF3C: "EuiccConfiguredData",
            0xBF43: "RAT (Rules Authorisation Table)",
            0xBF2B: "NotificationsList",
            0xBF55: "EimConfigurationData",
            0xBF56: "GetCertsResponse",
            0x90: "Nickname",
            0x91: "Service Provider",
            0x92: "Profile Name",
            0x95: "Profile Class",
            0x99: "Profile Policy Rules",
            0x9F70: "State",
            0x9F26: "Fallback Attribute",
            0x9F67: "Fallback Allowed",
            0x9F7B: "eCall Indication",
        }
        if tag in known:
            return known[tag]
        return f"{tag:02X}"

    def _build_style(self) -> ConsoleStyle:
        use_color = True
        if sys.stdout.isatty() is False:
            use_color = False

        if SCP03Config is not None and use_color:
            colors = SCP03Config.Colors
            return ConsoleStyle(
                header=colors.MINT,
                cyan=colors.CYAN,
                green=colors.GREEN,
                yellow=colors.WARNING,
                red=colors.FAIL,
                bold=colors.BOLD,
                end=colors.ENDC,
            )

        if use_color:
            return ConsoleStyle(
                header=_hex_to_ansi("#8FBCBB"),
                cyan=_hex_to_ansi("#88C0D0"),
                green=_hex_to_ansi("#A3BE8C"),
                yellow=_hex_to_ansi("#EBCB8B"),
                red=_hex_to_ansi("#BF616A"),
                bold="\033[1m",
                end="\033[0m",
            )

        return ConsoleStyle(header="", cyan="", green="", yellow="", red="", bold="", end="")

    def _setup_readline(self) -> None:
        if readline is None:
            return

        self._history_file = os.path.join(os.path.expanduser("~"), ".yggdrasim_scp11_history")
        try:
            if os.path.exists(self._history_file):
                readline.read_history_file(self._history_file)
            readline.set_history_length(1000)
        except Exception:
            pass

        atexit.register(self._save_history)
        readline.set_completer(self._completer)
        readline.set_completer_delims(" \t\n")

        has_libedit = False
        if readline.__doc__ is not None and "libedit" in readline.__doc__:
            has_libedit = True

        if has_libedit:
            readline.parse_and_bind("bind ^I rl_complete")
        else:
            readline.parse_and_bind("tab: complete")

        try:
            readline.parse_and_bind("set show-all-if-ambiguous on")
        except Exception:
            pass

    def _save_history(self) -> None:
        if readline is None:
            return
        if len(self._history_file) == 0:
            return
        try:
            readline.write_history_file(self._history_file)
        except Exception:
            pass

    def _completer(self, text: str, state: int) -> Optional[str]:
        if readline is None:
            return None

        line_buffer = readline.get_line_buffer().lstrip()
        if " " not in line_buffer:
            options: List[str] = []
            typed = text.upper()
            for command in self._primary_commands:
                if command.startswith(typed):
                    options.append(command)
            if state >= len(options):
                return None
            if len(options) == 1:
                return options[state] + " "
            return options[state]
        return None

    def _parse_activation_code(self, activation_code: str) -> Optional[Tuple[str, str]]:
        """Split an Activation Code into (SM-DP+ address, MatchingID).

        SGP.22 v3.1 section 4.1: the code is ``AC_Format$SM-DP+ address$AC_Token$...``
        with an ``LPA:`` prefix allowed, an AC_Format other than "1" is invalid,
        and the MatchingID "MAY be zero-length".
        """
        if "$" not in activation_code:
            return None
        parts = activation_code.split("$")
        if len(parts) < 3:
            return None
        ac_format = parts[0].strip()
        if ac_format.upper().startswith("LPA:"):
            ac_format = ac_format[4:].strip()
        if ac_format != "1":
            return None
        server_address = parts[1].strip()
        matching_id = parts[2].strip()
        if len(server_address) == 0:
            return None
        return server_address, matching_id

    def _as_https_url(self, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) == 0:
            return ""
        lowered = cleaned.lower()
        if lowered.startswith("http://") or lowered.startswith("https://"):
            return cleaned.rstrip("/")
        return f"https://{cleaned.rstrip('/')}"

    def _is_placeholder_es9_url(self, value: str) -> bool:
        lowered = value.strip().lower()
        if len(lowered) == 0:
            return True
        if "rsp.example.com" in lowered:
            return True
        if "example.com" in lowered:
            return True
        return False

    def _build_store_data_apdu(self, payload: bytes, p1: int = 0x91, p2: int = 0x00, cla: int = 0x80) -> bytes:
        if len(payload) > MAX_SHORT_APDU_DATA:
            raise ValueError("Payload too long for single APDU. Use chunking path for large payloads.")
        # GSMA SGP.22 v3.1 clause 5.7.2 Table 47: an ES10x STORE DATA (P1 b1
        # set, case 4) carries Le '00'; as case 3 a T=1 card may answer with
        # its status alone.
        apdu = bytes([cla, 0xE2, p1, p2, len(payload)]) + payload
        if p1 & 0x01:
            apdu += b"\x00"
        return apdu

    def _store_data_cla(self) -> int:
        """Return the CLA the active ES10b logical channel needs (TS 102 221 v18.4 §10.1.1)."""
        orchestrator = getattr(self, "orchestrator", None)
        cla_getter = getattr(orchestrator, "_current_es10b_store_data_cla", None)
        if callable(cla_getter):
            try:
                return int(cla_getter()) & 0xFF
            except Exception:
                return 0x80
        return 0x80

    def _send_store_data_blocks(self, payload: bytes, log_name: str) -> bytes:
        """Carry an over-long ES10x payload as a STORE DATA block sequence.

        SGP.22 v3.1 §2.5.5 sends the request in blocks of 255 bytes with a
        last block that may be shorter, and §5.7.2 Table 48 marks every block
        but the last with P1 '11'. The single-APDU retry ladder is not reused
        here on purpose: its rungs power-cycle the card, which would abandon a
        sequence the eUICC has already begun reassembling.
        """
        plan = plan_chunked_apdus(payload, cla=self._store_data_cla(), ins=0xE2, p1_last=0x91, le=0x00)
        print(
            f"{self._style.cyan}[*] {log_name}: {len(payload)} bytes exceed a short "
            f"APDU; chaining {len(plan)} STORE DATA blocks.{self._style.end}"
        )
        response = b""
        for chunk in plan:
            response = self.apdu_channel.send(
                chunk.apdu,
                f"{log_name} [Block {chunk.index + 1}/{chunk.total}]",
            )
        return response

    def _send_store_data_with_logical_fallback(self, payload: bytes, log_name: str) -> bytes:
        if len(payload) > MAX_SHORT_APDU_DATA:
            return self._send_store_data_blocks(payload, log_name)
        if bool(getattr(self, "_force_basic_es10b_store_data", False)) is False:
            orchestrator = getattr(self, "orchestrator", None)
            orchestrator_sender = getattr(orchestrator, "_send_es10b_store_data", None)
            if callable(orchestrator_sender):
                try:
                    return orchestrator_sender(payload, log_name, allow_stk_retry=True)
                except TypeError:
                    try:
                        return orchestrator_sender(payload, log_name)
                    except Exception:
                        pass
                except Exception:
                    pass
        apdu = self._build_store_data_apdu(payload)
        if bool(getattr(self, "_force_basic_es10b_store_data", False)):
            return self.apdu_channel.send(apdu, log_name)
        try:
            return self.apdu_channel.send(apdu, log_name)
        except Exception as base_error:
            print(
                f"{self._style.yellow}[*] {log_name} failed on base channel, retrying on logical channel 1."
                f"{self._style.end}"
            )
            card_session_restarted = self._reset_card_before_store_data_retry(
                log_name,
                "logical channel 1",
                base_error,
            )
            try:
                return self._send_store_data_on_logical_channel(payload, log_name, channel_number=1)
            except Exception as logical_error:
                print(
                    f"{self._style.yellow}[*] {log_name} failed on logical channel 1, retrying with STK mode."
                    f"{self._style.end}"
                )
                try:
                    # Sticky across the cascade: the logical-channel rung
                    # may already have power-cycled the card.
                    card_session_restarted = (
                        self._reset_card_before_store_data_retry(log_name, "STK mode", logical_error)
                        or card_session_restarted
                    )
                    return self._send_store_data_with_stk_mode(
                        payload,
                        log_name,
                        card_session_restarted=card_session_restarted,
                    )
                except Exception as stk_mode_error:
                    raise RuntimeError(
                        f"{base_error}; logical channel retry failed: {logical_error}; STK mode failed: {stk_mode_error}"
                    ) from stk_mode_error

    def _reset_card_before_store_data_retry(
        self,
        log_name: str,
        attempt_label: str,
        error: Optional[Exception] = None,
    ) -> bool:
        # The reset unpowers the card and reconnects, ending the card
        # session along with its proactive/STK state, logical channels
        # and selected AID. A status word means the card answered and
        # simply declined, so the link is healthy and a power cycle only
        # costs the session; a link that is actually broken raises out of
        # PC/SC instead and still reaches the reset below. Returns True
        # only when the card was power-cycled.
        if error is None or self._is_transport_link_failure(error) is False:
            return False
        reset = getattr(self.apdu_channel, "reset", None)
        if callable(reset) is False:
            return False
        try:
            reset()
        except Exception as reset_error:
            print(f"{self._style.yellow}[*] {log_name}: {attempt_label} reset skipped ({reset_error}).{self._style.end}")
            return False
        return True

    _CARD_STATUS_WORD_PATTERN = re.compile(r"APDU FAILED:\s*[0-9A-F]{4}")

    @classmethod
    def _is_transport_link_failure(cls, error: Exception) -> bool:
        # Positive evidence that the link failed: pyscard's exceptions
        # reach here unwrapped, and the transport's own link errors name
        # PC/SC. ``APDU Failed: XXXX`` is the card answering.
        if cls._CARD_STATUS_WORD_PATTERN.search(str(error).upper()) is not None:
            return False
        if (type(error).__module__ or "").startswith("smartcard."):
            return True
        return "PC/SC" in str(error)

    def _send_store_data_on_logical_channel(self, payload: bytes, log_name: str, channel_number: int = 1) -> bytes:
        open_response = self.apdu_channel.send(
            bytes([0x00, 0x70, 0x00, 0x00, channel_number & 0xFF]),
            f"{log_name} [OPEN LOGICAL CHANNEL]",
        )
        if len(open_response) == 0:
            raise RuntimeError("Logical channel open did not return a channel number.")
        active_channel = int(open_response[0])
        if active_channel <= 0 or active_channel > 19:
            raise RuntimeError(f"Unsupported logical channel returned by card: {active_channel}")

        try:
            # TS 102 221 v18.4 clause 10.1.1: '0X'/'8X' for channels 1 to 3,
            # '4X'/'CX' for 4 to 19.
            select_cla = cla_for_logical_channel(active_channel, base=0x00)
            aid = self.cfg.AID_ISD_R
            select_apdu = bytes([select_cla, 0xA4, 0x04, 0x00, len(aid)]) + aid
            self.apdu_channel.send(select_apdu, f"{log_name} [SELECT ISD-R CH{active_channel}]")
            logical_apdu = self._build_store_data_apdu(
                payload, cla=cla_for_logical_channel(active_channel, base=0x80)
            )
            return self.apdu_channel.send(logical_apdu, f"{log_name} [CH{active_channel}]")
        finally:
            try:
                close_apdu = bytes([0x00, 0x70, 0x80, active_channel & 0xFF, 0x00])
                self.apdu_channel.send(close_apdu, f"{log_name} [CLOSE LOGICAL CHANNEL {active_channel}]")
            except Exception:
                pass

    def _send_store_data_with_stk_mode(
        self,
        payload: bytes,
        log_name: str,
        card_session_restarted: bool = False,
    ) -> bytes:
        print(f"{self._style.yellow}[*] {log_name}: entering STK mode bootstrap.{self._style.end}")
        with redirect_stdout(io.StringIO()):
            self.apdu_channel.send(
                TERMINAL_CAPABILITY_LPAD_IPAD,
                f"{log_name} [STK MODE TERMINAL CAPABILITY]",
            )
            aid = self.cfg.AID_ISD_R
            select_apdu = bytes([0x00, 0xA4, 0x04, 0x00, len(aid)]) + aid
            self.apdu_channel.send(select_apdu, f"{log_name} [STK MODE SELECT ISD-R]")
            # TERMINAL PROFILE belongs to the UICC initialization procedure
            # (TS 102 223 v18.3 §5.1), so it goes out only when the reset
            # above actually started a card session;
            # mid-session it would restart the toolkit negotiation the STK
            # bring-up already completed. The toolchain's one profile claims
            # every facility, so the proactive commands a toolkit card
            # answers it with are drained before ES10b goes out.
            if card_session_restarted:
                self._send_terminal_profile_draining(
                    f"{log_name} [STK MODE TERMINAL PROFILE]"
                )
        stk_mode_apdu = self._build_store_data_apdu(payload, cla=0x80)
        return self.apdu_channel.send(stk_mode_apdu, f"{log_name} [STK MODE BASIC]")

    def _send_terminal_profile_draining(self, log_name: str) -> None:
        """TERMINAL PROFILE, then FETCH and acknowledge what the card opens with it.

        An open proactive cycle makes the eUICC refuse the ES10b STORE DATA
        that follows with '69 85'. A channel without raw exchange (test stubs)
        only gets the profile.
        """
        exchange = getattr(self.apdu_channel, "exchange", None)
        if callable(exchange) is False:
            self.apdu_channel.send(terminal_profile_apdu(), log_name)
            return
        _, sw1, sw2 = exchange(terminal_profile_apdu(), log_name)
        channel = self.apdu_channel

        def owe_reset() -> None:
            # The transport gives the reset before the next command (TS 102 223 V18.3 §6.4.7).
            if hasattr(type(channel), "card_restart_owed"):
                channel.card_restart_owed = "UICC Reset"

        drain_proactive_commands(exchange, sw1, sw2, log_name, on_uicc_reset=owe_reset)

    def _decode_euicc_configured_data(self, raw_data: bytes) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "default_smdp": "",
            "root_smds_primary": "",
            "root_smds_additional": [],
            "allowed_ci_pkid": [],
        }
        if len(raw_data) == 0:
            return result

        parsed = self._parse_tlv_simple(raw_data)
        root_value = b""
        if 0xBF3C in parsed:
            bf3c_value = parsed[0xBF3C]
            if isinstance(bf3c_value, list):
                if len(bf3c_value) > 0 and isinstance(bf3c_value[0], bytes):
                    root_value = bf3c_value[0]
            elif isinstance(bf3c_value, bytes):
                root_value = bf3c_value
        else:
            root_value = raw_data

        inner = self._parse_tlv_simple(root_value)

        default_values = self._extract_text_values(inner, 0x80)
        if len(default_values) > 0:
            result["default_smdp"] = default_values[0]

        primary_smds_values = self._extract_text_values(inner, 0x81)
        if len(primary_smds_values) > 0:
            result["root_smds_primary"] = primary_smds_values[0]

        additional_smds_values: List[str] = []
        additional_smds_values.extend(self._extract_text_values(inner, 0x82))
        additional_smds_values.extend(self._extract_nested_additional_smds(inner))
        result["root_smds_additional"] = self._dedupe_preserving_order(additional_smds_values)

        pkid_values = self._extract_text_values(inner, 0x83)
        result["allowed_ci_pkid"] = self._dedupe_preserving_order(pkid_values)
        return result

    def _extract_nested_additional_smds(self, parsed_tlv: Dict[int, Any]) -> List[str]:
        output: List[str] = []
        if 0xA2 not in parsed_tlv:
            return output

        values = parsed_tlv[0xA2]
        blobs: List[bytes] = []
        if isinstance(values, list):
            for item in values:
                if isinstance(item, bytes):
                    blobs.append(item)
        elif isinstance(values, bytes):
            blobs.append(values)

        # additionalRootDsAddresses is SEQUENCE OF UTF8String (SGP.22 v3.1
        # section 5.7.3): automatic tagging names the SEQUENCE OF A2 but leaves
        # its elements as universal UTF8String, tag 0C.
        for blob in blobs:
            nested = self._parse_tlv_simple(blob)
            nested_values = self._extract_text_values(nested, 0x0C)
            if len(nested_values) > 0:
                output.extend(nested_values)
            else:
                output.append(self._decode_text_or_hex(blob))
        return output

    def _extract_text_values(self, parsed_tlv: Dict[int, Any], tag: int) -> List[str]:
        if tag not in parsed_tlv:
            return []

        raw_values = parsed_tlv[tag]
        normalized: List[bytes] = []
        if isinstance(raw_values, list):
            for item in raw_values:
                if isinstance(item, bytes):
                    normalized.append(item)
        elif isinstance(raw_values, bytes):
            normalized.append(raw_values)

        output: List[str] = []
        for value in normalized:
            output.append(self._decode_text_or_hex(value))
        return output

    def _decode_text_or_hex(self, value: bytes) -> str:
        # UTF8String values may carry multi-octet characters (SGP.22 v3.1
        # section 2.4a.2); only undecodable bytes and control characters
        # fall back to hex.
        try:
            text = value.decode("utf-8")
        except UnicodeDecodeError:
            return value.hex().upper()

        clean_text = text.replace("\x00", "").strip()
        if len(clean_text) == 0:
            return value.hex().upper()
        for char in clean_text:
            code = ord(char)
            if code < 0x20 or code == 0x7F:
                return value.hex().upper()
        return clean_text

    def _print_guarded_provisioning_message(self) -> None:
        print(
            f"{self._style.yellow}[-] Not executed: operation requires authenticated provisioning context."
            f"{self._style.end}"
        )
        print("    Required preconditions:")
        print("    | 1) SCP11 channel and ES10b server authentication established")
        print("    | 2) Matching eIM/profile trust context")
        print("    | 3) Provisioning flow support enabled for metadata/POL operations")

    def _collect_profile_metadata(self) -> List[ProfileMetadataView]:
        raw_data = self._fetch_profiles_raw()
        if len(raw_data) == 0:
            return []
        rows = self._decode_profile_metadata_rows(raw_data)
        return rows

    def _find_profile_metadata(self, identifier: str) -> Optional[ProfileMetadataView]:
        target = identifier.strip().upper()
        if len(target) == 0:
            return None

        entries = self._collect_profile_metadata()
        for entry in entries:
            if entry.iccid.upper() == target:
                return entry
            if entry.aid.upper() == target:
                return entry
            alias = self._resolve_alias_for_aid(entry.aid)
            if alias is None:
                continue
            if alias == target:
                return entry

        resolved = self._resolve_profile_target(identifier)
        if resolved is None:
            return None
        tag_type, value_hex = resolved
        for entry in entries:
            if tag_type == self.TAG_AID:
                if entry.aid.upper() == value_hex.upper():
                    return entry
                continue
            if tag_type == self.TAG_ICCID:
                if self._encode_iccid_for_command(entry.iccid).upper() == value_hex.upper():
                    return entry
        return None

    def _decode_profile_metadata_rows(self, raw_data: bytes) -> List[ProfileMetadataView]:
        rows: List[ProfileMetadataView] = []
        profiles, _error_code = split_profile_info_list(raw_data)
        for blob in profiles:
            parsed = self._parse_tlv_simple(blob)
            row = self._profile_metadata_from_parsed(parsed, blob)
            if row is not None:
                rows.append(row)
        return rows

    def _profile_metadata_from_parsed(self, parsed: Dict[int, Any], blob: bytes) -> Optional[ProfileMetadataView]:
        iccid_bytes = self._get_tag(parsed, 0x5A)
        if not isinstance(iccid_bytes, bytes):
            return None

        iccid = self._swap_nibbles(iccid_bytes.hex().upper())

        aid = ""
        aid_bytes = self._get_tag(parsed, 0x4F) or self._get_tag(parsed, 0xA0)
        if isinstance(aid_bytes, bytes):
            aid = aid_bytes.hex().upper()

        state = "DISABLED"
        state_bytes = self._get_tag(parsed, 0x9F70)
        if isinstance(state_bytes, bytes):
            state_value = int.from_bytes(state_bytes, "big")
            if state_value == 1:
                state = "ENABLED"

        profile_class = "OPER"
        class_bytes = self._get_tag(parsed, 0x95)
        if isinstance(class_bytes, bytes):
            class_value = int.from_bytes(class_bytes, "big")
            class_map = {0: "TEST", 1: "PROV", 2: "OPER"}
            profile_class = class_map.get(class_value, "OPER")

        nickname = self._decode_optional_text(self._get_tag(parsed, 0x90))
        service_provider = self._decode_optional_text(self._get_tag(parsed, 0x91))
        profile_name = self._decode_optional_text(self._get_tag(parsed, 0x92))

        ppr_hex = ""
        ppr_bytes = self._get_tag(parsed, 0x99)
        if isinstance(ppr_bytes, bytes):
            ppr_hex = ppr_bytes.hex().upper()

        additional_fields = self._extract_additional_profile_fields(blob)

        return ProfileMetadataView(
            iccid=iccid,
            aid=aid,
            state=state,
            profile_class=profile_class,
            nickname=nickname,
            service_provider=service_provider,
            profile_name=profile_name,
            profile_policy_rules_hex=ppr_hex,
            additional_fields=additional_fields,
            esim_port=_profile_esim_port(self._get_tag(parsed, 0x9F24)),
        )

    def _extract_additional_profile_fields(self, blob: bytes) -> List[Tuple[str, str]]:
        additional_fields: List[Tuple[str, str]] = []
        skip_tags = {0x4F, 0x5A, 0x90, 0x91, 0x92, 0x95, 0x99, 0x9F24, 0x9F70, 0xA0}
        for tag, value, constructed in self._parse_tlv_nodes(blob):
            if tag in skip_tags:
                continue
            if constructed:
                continue
            label = self._resolve_tag_name(tag, None)
            rendered = self._decode_profile_metadata_extra_value(tag, value)
            additional_fields.append((label, rendered))
        return additional_fields

    def _decode_profile_metadata_extra_value(self, tag: int, value: bytes) -> str:
        if len(value) == 0:
            return "(empty)"
        return self._decode_scalar_value(tag, value)

    def _decode_optional_text(self, value: Any) -> str:
        if not isinstance(value, bytes):
            return ""
        decoded = self._decode_text_or_hex(value)
        if len(decoded) == 0:
            return ""
        return decoded

    def _decode_ppr_ids(self, ppr_hex: str) -> str:
        if len(ppr_hex) < 2:
            return "unknown"
        try:
            raw = bytes.fromhex(ppr_hex)
        except ValueError:
            return "invalid"
        if len(raw) == 0:
            return "unknown"

        # X.690 8.6.2: the initial octet counts the unused bits (0..7); an
        # empty BIT STRING is the single octet 00.
        unused_bits = raw[0]
        if unused_bits > 7:
            return "invalid"
        payload = raw[1:]
        if len(payload) == 0:
            return "none" if unused_bits == 0 else "invalid"

        labels: List[str] = []
        bit_index = 0
        for byte_index, byte_value in enumerate(payload):
            for mask_bit in range(7, -1, -1):
                is_last_byte = byte_index == len(payload) - 1
                if is_last_byte:
                    if mask_bit < unused_bits:
                        continue
                is_set = ((byte_value >> mask_bit) & 0x01) == 0x01
                if is_set:
                    if bit_index == 0:
                        labels.append("pprUpdateControl")
                    elif bit_index == 1:
                        labels.append("ppr1-disable-not-allowed")
                    elif bit_index == 2:
                        labels.append("ppr2-delete-not-allowed")
                    else:
                        labels.append(f"bit{bit_index}")
                bit_index += 1
        if len(labels) == 0:
            return "none"
        return ", ".join(labels)

    def _print_euicc_info1_compact(self, response: bytes) -> None:
        if decode_euicc_info1_summary is None:
            self._print_tlv_tree_bytes(response, indent=1, parent_tag=0xBF20)
            return

        summary = decode_euicc_info1_summary(response)
        if len(summary) == 0:
            self._print_tlv_tree_bytes(response, indent=1, parent_tag=0xBF20)
            return

        svn = str(summary.get("svn", "")).strip()
        if len(svn) > 0:
            print(f"    | SVN                  : {svn}")
        print(f"    | CI PK Verify Entries  : {summary.get('ci_pk_verify_entries', 0)}")
        print(f"    | CI PK Sign Entries    : {summary.get('ci_pk_sign_entries', 0)}")

    def _print_euicc_info2_compact(self, response: bytes) -> None:
        if build_euicc_info2_detail_lines is None:
            print(f"    | Raw response          : {self._short_display_hex(response.hex().upper(), 120)}")
            return

        for indent_level, label, value in build_euicc_info2_detail_lines(response):
            prefix = "    | "
            if indent_level > 0:
                prefix = "    | " + ("  " * indent_level)
            print(f"{prefix}{label:<20}: {value}")

    def _print_rat_compact(self, response: bytes) -> None:
        if decode_rat_rules is None:
            self._print_tlv_tree_bytes(response, indent=1, parent_tag=0xBF43)
            return

        rules = decode_rat_rules(response)
        print(f"    | Rules                : {len(rules)}")
        if len(rules) == 0:
            return

        first_rule = rules[0]
        if "pprIdsRaw" in first_rule:
            print(f"    | PPR IDs Raw          : {first_rule['pprIdsRaw']}")
        if "pprIds" in first_rule:
            print(f"    | PPR IDs Meaning      : {first_rule['pprIds']}")
        operators = first_rule.get("allowedOperators", [])
        print(f"    | Allowed Operators    : {len(operators) if isinstance(operators, list) else 0}")
        if isinstance(operators, list) and len(operators) > 0:
            operator = operators[0]
            details = []
            if "mccMnc" in operator:
                details.append(f"mccMnc={operator['mccMnc']}")
            if "gid1" in operator:
                details.append(f"gid1={operator['gid1']}")
            if "gid2" in operator:
                details.append(f"gid2={operator['gid2']}")
            print(f"    | First Operator       : {', '.join(details)}")
        if "pprFlagsRaw" in first_rule:
            print(f"    | PPR Flags Raw        : {first_rule['pprFlagsRaw']}")
        if "pprFlags" in first_rule:
            print(f"    | PPR Flags Meaning    : {first_rule['pprFlags']}")

    def _print_get_certs_compact(self, response: bytes) -> None:
        if decode_get_certs_response is None:
            print(f"    | Raw response          : {self._short_display_hex(response.hex().upper(), 120)}")
            return

        decoded = decode_get_certs_response(response)
        if len(decoded) == 0:
            print(f"    | Raw response          : {self._short_display_hex(response.hex().upper(), 120)}")
            return
        if "error" in decoded:
            print(f"    | Result               : {decoded['error']}")
            return

        eum = decoded.get("eumCertificate", b"")
        euicc = decoded.get("euiccCertificate", b"")
        for label, value in (("EUM Certificate", eum), ("eUICC Certificate", euicc)):
            if not isinstance(value, bytes) or len(value) == 0:
                print(f"    | {label:<21}: Absent")
        palette = {
            "ok": self._style.green,
            "warn": self._style.yellow,
            "fail": self._style.red,
            "end": self._style.end,
        }
        for line in format_certificate_rows(get_certs_rows(eum, euicc), min_label_width=21, palette=palette):
            print(line)
        if isinstance(eum, bytes) and len(eum) > 0:
            print(f"    | EUM Cert Bytes       : {len(eum)}")
            print(f"    | EUM Cert DER Hex     : {eum.hex().upper()}")
        if isinstance(euicc, bytes) and len(euicc) > 0:
            print(f"    | eUICC Cert Bytes     : {len(euicc)}")
            print(f"    | eUICC Cert DER Hex   : {euicc.hex().upper()}")

    def _print_eim_configuration_compact(self, response: bytes) -> None:
        if self.orchestrator is None or decode_eim_configuration_entries is None:
            self._print_tlv_tree_bytes(response, indent=1, parent_tag=0xBF55)
            return

        entries = decode_eim_configuration_entries(response)
        print(f"    | eIM Entries           : {len(entries)}")
        if len(entries) == 0:
            return

        for index, entry in enumerate(entries, start=1):
            summary = self._format_eim_entry_summary(
                {
                    "index": str(index),
                    "eim_fqdn": str(entry.get("eim_fqdn", "")).strip(),
                    "eim_id": str(entry.get("eim_id", "")).strip(),
                    "eim_id_type": str(entry.get("eim_id_type", "")).strip(),
                }
            )
            print(f"    | eIM #{index:<2}             : {summary}")

    def _format_eim_entry_summary(self, entry: Dict[str, Any]) -> str:
        index = str(entry.get("index", "")).strip()
        fqdn = str(entry.get("eim_fqdn", "")).strip()
        eim_id = str(entry.get("eim_id", "")).strip()
        eim_id_type = str(entry.get("eim_id_type", "")).strip()
        parts: List[str] = []
        if len(index) > 0:
            parts.append(f"#{index}")
        if len(fqdn) > 0:
            parts.append(f"fqdn={fqdn}")
        if len(eim_id) > 0:
            parts.append(f"id={eim_id}")
        if len(eim_id_type) > 0:
            parts.append(f"type={eim_id_type}")
        if len(parts) == 0:
            return "(empty)"
        return ", ".join(parts)

    def _first_bytes(self, value: Any) -> Optional[bytes]:
        if isinstance(value, bytes):
            return value
        if isinstance(value, list):
            if len(value) == 0:
                return None
            if isinstance(value[0], bytes):
                return value[0]
        return None

    def _print_help_rows(self, rows: List[Tuple[str, str]]) -> None:
        for usage, description in rows:
            print(f"  {usage:<{self.HELP_USAGE_WIDTH}} {description}")

    def _print_notifications_list_compact(self, response: bytes) -> None:
        if decode_notifications_response is None:
            print("    | Notification Entries : (Empty)")
            return

        decoded = decode_notifications_response(response)
        notifications = decoded.get("notifications", [])
        package_results = decoded.get("package_results", [])
        error_text = str(decoded.get("error", "")).strip()
        if len(error_text) > 0:
            print(f"    | Result               : {error_text}")
            return

        print(f"    | Notification Entries : {len(notifications)}")
        if len(package_results) > 0:
            print(f"    | Package Results      : {len(package_results)}")
        if len(notifications) == 0:
            return

        first = notifications[0]
        if "seqNumber" in first:
            print(f"    | Seq Number           : {first['seqNumber']}")
        if "operation" in first:
            print(f"    | Operation            : {first['operation']}")
        if "notificationAddress" in first:
            print(f"    | Server/FQDN          : {first['notificationAddress']}")
        if "iccid" in first:
            print(f"    | ICCID                : {first['iccid']}")

    def _short_display_hex(self, text: str, max_len: int = 64) -> str:
        if len(text) <= max_len:
            return text
        return text[:max_len] + "..."

    def _count_tag_recursive(self, data: bytes, wanted_tag: int) -> int:
        count = 0
        nodes = self._parse_tlv_nodes(data)
        for tag, value, is_constructed in nodes:
            if tag == wanted_tag:
                count += 1
            if is_constructed:
                count += self._count_tag_recursive(value, wanted_tag)
        return count

    def _collect_tag_recursive(self, data: bytes, wanted_tag: int) -> List[bytes]:
        collected: List[bytes] = []
        nodes = self._parse_tlv_nodes(data)
        for tag, value, is_constructed in nodes:
            if tag == wanted_tag:
                collected.append(value)
            if is_constructed:
                nested = self._collect_tag_recursive(value, wanted_tag)
                for entry in nested:
                    collected.append(entry)
        return collected

    def _dedupe_preserving_order(self, values: List[str]) -> List[str]:
        seen: Dict[str, bool] = {}
        output: List[str] = []
        for value in values:
            if value in seen:
                continue
            seen[value] = True
            output.append(value)
        return output

    def _decode_profiles(self, raw_data: bytes) -> List[ProfileRow]:
        if TlvParser is None:
            return self._decode_profiles_with_local_parser(raw_data)
        return self._decode_profiles_with_tlv_parser(raw_data)

    def _decode_profiles_with_tlv_parser(self, raw_data: bytes) -> List[ProfileRow]:
        rows: List[ProfileRow] = []
        profiles, _error_code = split_profile_info_list(raw_data)
        for blob in profiles:
            row = self._decode_single_profile(blob)
            if row is not None:
                rows.append(row)
        return rows

    def _decode_single_profile(self, blob: bytes) -> Optional[ProfileRow]:
        parsed = TlvParser.parse(blob)
        return self._profile_row_from_parsed(parsed)

    def _decode_profiles_with_local_parser(self, raw_data: bytes) -> List[ProfileRow]:
        rows: List[ProfileRow] = []
        profiles, _error_code = split_profile_info_list(raw_data)
        for blob in profiles:
            parsed = self._parse_tlv_simple(blob)
            row = self._profile_row_from_parsed(parsed)
            if row is not None:
                rows.append(row)
        return rows

    def _profile_row_from_parsed(self, parsed: Dict[int, Any]) -> Optional[ProfileRow]:
        aid_bytes = self._get_tag(parsed, 0x4F) or self._get_tag(parsed, 0xA0)
        iccid_bytes = self._get_tag(parsed, 0x5A)
        state_bytes = self._get_tag(parsed, 0x9F70, b"\x00")
        class_bytes = self._get_tag(parsed, 0x95, b"\x02")
        name_bytes = self._get_tag(parsed, 0x90) or self._get_tag(parsed, 0x92) or self._get_tag(parsed, 0x91)

        if iccid_bytes is None:
            return None

        if isinstance(aid_bytes, bytes):
            aid = aid_bytes.hex().upper()
        else:
            aid = ""

        if isinstance(iccid_bytes, bytes):
            iccid_raw = iccid_bytes.hex().upper()
        else:
            iccid_raw = ""
        iccid = self._swap_nibbles(iccid_raw)

        if isinstance(state_bytes, bytes):
            state_value = int.from_bytes(state_bytes, "big")
        else:
            state_value = 0
        state = "ENABLED" if state_value == 1 else "DISABLED"

        if isinstance(class_bytes, bytes):
            class_value = int.from_bytes(class_bytes, "big")
        else:
            class_value = 2
        class_map = {0: "TEST", 1: "PROV", 2: "OPER"}
        profile_class = class_map.get(class_value, "OPER")

        nickname = "Unknown"
        if isinstance(name_bytes, bytes):
            try:
                nickname = name_bytes.decode("utf-8", "ignore").strip()
            except Exception:
                nickname = name_bytes.hex().upper()
        if nickname == "Unknown" and len(iccid) > 0:
            nickname = f"ICCID-{iccid[-4:]}"

        fallback_bytes = self._get_tag(parsed, 0x9F26)
        fallback: Optional[bool] = None
        if isinstance(fallback_bytes, bytes) and len(fallback_bytes) > 0:
            fallback = fallback_bytes[0] != 0x00
        elif self._profile_info_tag_list_honoured:
            # SGP.32 §2.11.1.1 declares fallbackAttribute DEFAULT FALSE, so DER
            # omits it on every Profile that is not the Fallback Profile. Only
            # a response to a tag list naming '9F26' makes that absence mean
            # FALSE rather than "not asked for".
            fallback = False

        allowed_bytes = self._get_tag(parsed, 0x9F67)
        fallback_allowed: Optional[bool] = None
        if isinstance(allowed_bytes, bytes) and len(allowed_bytes) > 0:
            fallback_allowed = allowed_bytes[0] != 0x00
        elif self._profile_info_tag_list_honoured:
            # Absent is not "unknown" once the tag list named '9F67': §3.4.6
            # step 4 treats an absent flag exactly as FALSE.
            fallback_allowed = False

        return ProfileRow(
            iccid=iccid,
            state=state,
            profile_class=profile_class,
            nickname=nickname,
            aid=aid,
            fallback=fallback,
            fallback_allowed=fallback_allowed,
            esim_port=_profile_esim_port(self._get_tag(parsed, 0x9F24)),
        )

    def _get_tag(self, parsed: Dict[int, Any], tag: int, default: Any = None) -> Any:
        if TlvParser is not None:
            return TlvParser.get_first(parsed, tag, default)

        if tag not in parsed:
            return default
        value = parsed[tag]
        if isinstance(value, list):
            if len(value) == 0:
                return default
            return value[0]
        return value

    def _parse_tlv_simple(self, data: bytes) -> Dict[int, Any]:
        parsed: Dict[int, Any] = {}
        index = 0
        while index < len(data):
            tag = data[index]
            index += 1

            if (tag & 0x1F) == 0x1F:
                while index < len(data):
                    octet = data[index]
                    tag = (tag << 8) | octet
                    index += 1
                    if (octet & 0x80) == 0:
                        break

            if index >= len(data):
                break

            length, length_size = self._decode_length(data, index)
            if length_size == 0:
                break
            index += length_size

            value_end = index + length
            if value_end > len(data):
                break
            value = data[index:value_end]
            index = value_end

            if tag in parsed:
                existing = parsed[tag]
                if isinstance(existing, list):
                    existing.append(value)
                else:
                    parsed[tag] = [existing, value]
            else:
                parsed[tag] = value

        return parsed

    def _decode_length(self, data: bytes, offset: int) -> Tuple[int, int]:
        if offset >= len(data):
            return 0, 0
        first = data[offset]
        if first < 0x80:
            return first, 1
        count = first & 0x7F
        if count == 0 or count == 0x7F:
            # Indefinite form and the reserved octet 0xFF (X.690 8.1.3.5 c).
            return 0, 0
        end = offset + 1 + count
        if end > len(data):
            return 0, 0
        return int.from_bytes(data[offset + 1 : end], "big"), 1 + count

    def _swap_nibbles(self, text: str) -> str:
        output = []
        i = 0
        while i < len(text):
            if i + 1 < len(text):
                output.append(text[i + 1] + text[i])
            else:
                output.append(text[i])
            i += 2
        return "".join(output).replace("F", "")
