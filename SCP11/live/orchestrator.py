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

"""SCP11 relay orchestrator.

This module is the relay implementation used by both ``SCP11.live`` and the
``SCP11.test`` compatibility entrypoint.
"""

import base64
import binascii
import copy
import os
import re
import time
from typing import Any, Callable, NamedTuple, Optional, Sequence, Union

from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils as asym_utils
from SCP03.logic.sgp32_decode import decode_eim_acknowledgements
from SCP03.logic.sgp32_decode import decode_eim_configuration_entries as decode_eim_configuration_entries_shared
from SCP03.logic.sgp32_decode import decode_eim_configuration_entry as decode_eim_configuration_entry_shared
from SCP11.shared.ber_tlv import decode_object_identifier, read_ber_tlv
from SCP11.shared.eim_configuration_data import TERMINAL_CAPABILITY_LPAD_IPAD
from SCP11.shared import immediate_enable
from SCP11.shared.get_eid import GET_EID_REQUEST, eid_value
from SCP11.shared.gsma_error_codes import (
    SGP22_BPP_COMMAND_ID,
    SGP22_PROFILE_INSTALLATION_RESULT_REASON,
    describe_sgp22_notification_sent_result,
    describe_sgp22_notifications_list_result_error,
    describe_sgp32_eim_package_error,
)
from SCP11.shared.iccid import decode_bcd_digits, decode_ef_iccid
from SCP11.shared.rsp_roles import PROFILE_BINDING_ROLES, SERVER_AUTH_ROLES, check_rsp_role
from SCP11.shared.notification_event import (
    decode_notification_operation_contents,
    decode_notification_operation_decoded,
    record_notification_parse_error,
)
from SCP11.shared.trace_dump import (
    print_eim_package_wrapper_summary,
    print_hex_payload,
    print_store_data_chunk_plan,
    print_tlv_decode,
    split_tlv_aware_chunks,
)
from yggdrasim_common.apdu_chunking import cla_for_logical_channel
from yggdrasim_common.process_debug import debug_print
from yggdrasim_common.stk_terminal import (
    answer_proactive_command,
    terminal_profile_apdu,
)
from yggdrasim_common.progress import progress_session
from yggdrasim_common.terminal_output import status_print as print

try:
    from .crypto_engine import CryptoEngine
    from .eim_packages import (
        DOWNLOAD_DATA_ACTIVATION_CODE,
        DOWNLOAD_DATA_CONTACT_DEFAULT_SMDP,
        DOWNLOAD_DATA_CONTACT_SMDS,
        TYPE_EUICC_CONFIGURATION,
        TYPE_EIM_CONFIGURATION_OBJECT,
        TYPE_GENERIC,
        TYPE_INDIRECT_PROFILE_DOWNLOAD,
        TYPE_PROFILE_DOWNLOAD_TRIGGER,
        TYPE_PROFILE_STATE_MANAGEMENT,
        package_changes_eim_configuration,
        package_changes_enabled_profile,
        parse_eim_package,
    )
    from .models import (
        AuthenticateClientRequest,
        BACKEND_MODE_LOCAL_SGP26,
        CancelSessionRequest,
        EimPollRequest,
        EimPollResponse,
        GetBoundProfilePackageRequest,
        HandleNotificationRequest,
        InitiateAuthenticationRequest,
        SCP11SessionState,
    )
    from .payload_builder import PayloadBuilder
    from .pysim_support import (
        decode_certificate,
        decode_authenticate_server_response,
        decode_initialise_secure_channel_request as decode_initialise_secure_channel_request_pysim,
        decode_list_notification_response,
        decode_pending_notification,
        decode_prepare_download_response,
        decode_retrieve_notifications_list_response,
        encode_cancel_session_request,
        encode_notification_sent_request,
        extract_euicc_signed1,
        extract_euicc_signed2,
        get_certificate_authority_key_identifier,
        verify_certificate_against_ca_bundle,
    )
except ImportError:
    from crypto_engine import CryptoEngine
    from eim_packages import (
        DOWNLOAD_DATA_ACTIVATION_CODE,
        DOWNLOAD_DATA_CONTACT_DEFAULT_SMDP,
        DOWNLOAD_DATA_CONTACT_SMDS,
        TYPE_EUICC_CONFIGURATION,
        TYPE_EIM_CONFIGURATION_OBJECT,
        TYPE_GENERIC,
        TYPE_INDIRECT_PROFILE_DOWNLOAD,
        TYPE_PROFILE_DOWNLOAD_TRIGGER,
        TYPE_PROFILE_STATE_MANAGEMENT,
        package_changes_eim_configuration,
        package_changes_enabled_profile,
        parse_eim_package,
    )
    from models import (
        AuthenticateClientRequest,
        BACKEND_MODE_LOCAL_SGP26,
        CancelSessionRequest,
        EimPollRequest,
        EimPollResponse,
        GetBoundProfilePackageRequest,
        HandleNotificationRequest,
        InitiateAuthenticationRequest,
        SCP11SessionState,
    )
    from payload_builder import PayloadBuilder
    from pysim_support import (
        decode_certificate,
        decode_authenticate_server_response,
        decode_initialise_secure_channel_request as decode_initialise_secure_channel_request_pysim,
        decode_list_notification_response,
        decode_pending_notification,
        decode_prepare_download_response,
        decode_retrieve_notifications_list_response,
        encode_cancel_session_request,
        encode_notification_sent_request,
        extract_euicc_signed1,
        extract_euicc_signed2,
        get_certificate_authority_key_identifier,
        verify_certificate_against_ca_bundle,
    )


def _print_trace_note(text: str, *, heading: bool = False) -> None:
    # The connect phase narrates between the transport's --debug exchanges, so
    # its lines print wherever those do. Imported here because this module does
    # not otherwise load the transport and its card-backend dependencies.
    from SCP11.transport import print_apdu_trace_note

    print_apdu_trace_note(text, heading=heading)


class EimEntryRemovedError(RuntimeError):
    """The eIM an eIM sweep selected is no longer in the card's eIM configuration (BF55)."""


# SGP.32 v1.3 IpaCapabilities ipaFeatures bits.
IPA_FEATURE_DIRECT = 0
IPA_FEATURE_INDIRECT = 1
IPA_FEATURE_EIM_DOWNLOAD_DATA_HANDLING = 2
INDIRECT_DOWNLOAD_ENV = "YGGDRASIM_IPA_INDIRECT_DOWNLOAD"


def _indirect_download_preferred() -> bool:
    """YGGDRASIM_IPA_INDIRECT_DOWNLOAD: run an Activation Code or contactSmds trigger through the eIM too."""
    return os.environ.get(INDIRECT_DOWNLOAD_ENV, "").strip().lower() in ("1", "true", "yes", "on")


class EventRetrievalAnswer(NamedTuple):
    """How an RSP session ended when the server it authenticated was an SM-DS.

    Over ES11 the SM-DS answers AuthenticateClient with the Event Records
    (SGP.22 v3.1 §3.6.2 step 8), each an EventID and the address of the RSP
    Server it is to be taken to. Over ESipa the eIM keeps the records and
    answers the SM-DS transactionId, with a ProfileDownloadTriggerRequest when
    it wants a download started (SGP.32 v1.3 §3.9.2.2 step 14).
    """

    events: tuple[tuple[str, str], ...] = ()
    by_eim: bool = False
    trigger: bytes = b""


# A ProfileDownloadTriggerRequest that rides in the eIM's Event Retrieval answer is followed; one that
# arrives the same way inside that download is not, so an eIM cannot keep the IPA in a chain of them.
MAX_EVENT_RETRIEVAL_TRIGGER_DEPTH = 1


class SGP22Orchestrator:
    """Phase-based SCP11/SGP.22 orchestration with pluggable transport/provider."""

    # CancelSessionReason, SGP.22 v2.7 §5.7.14 (all seven values).
    CANCEL_SESSION_REASON_END_USER_REJECTION = 0
    CANCEL_SESSION_REASON_POSTPONED = 1
    CANCEL_SESSION_REASON_TIMEOUT = 2
    CANCEL_SESSION_REASON_PPR_NOT_ALLOWED = 3
    CANCEL_SESSION_REASON_METADATA_MISMATCH = 4
    CANCEL_SESSION_REASON_LOAD_BPP_EXECUTION_ERROR = 5
    CANCEL_SESSION_REASON_UNDEFINED = 127

    def __init__(self, cfg: Any, apdu_channel: Any, profile_provider: Optional[Any] = None):
        self.cfg = cfg
        self.apdu_channel = apdu_channel
        self.profile_provider = profile_provider
        self.state = SCP11SessionState()
        self.cert_auth = None
        self.key_auth = None
        self.cert_pb = None
        self.key_pb = None
        self._local_credentials_loaded = False
        self._stk_open_channel_socket = None
        self._stk_open_channel_request_fields: dict[str, Any] = {}
        self._eim_poll_debug_enabled = False
        self._use_stk_mode_for_es10b_store_data = False
        self._es10b_logical_channel = 0
        # Latched True once this card has answered BF2B
        # RetrieveNotificationsList on a channel where it refused BF28
        # ListNotifications. SGP.32's ES10b function table carries no
        # ListNotification, so an IoT eUICC may implement only BF2B;
        # skipping BF28 afterwards keeps a per-command notification read
        # from re-probing a command the card has already declined.
        self._es10b_list_notifications_unsupported = False
        # Tracks whether the full init sequence (TERMINAL CAPABILITY +
        # SELECT ISD-R + logical-channel bootstrap) has already been
        # applied in the current transport session. Subsequent
        # ``_phase_connect`` calls skip the one-per-session handshake
        # APDUs and only re-SELECT ISD-R. Cleared when the transport is
        # cold-reset or rebuilt (see ``_reset_apdu_channel_for_recovery``).
        self._phase_connect_complete = False
        # Set True once any configured eIM entry successfully reaches the
        # server during ``run_eim_poll``. Consumed by the console layer to
        # gate the post-download notification auto-clear sweep: if nothing
        # was delivered server-side, on-card notifications must be kept.
        self._last_eim_poll_reached_server = False
        # Downloads an eIM package started in this run_eim_poll that failed: the
        # poll goes on and the eIM is told, and the console fails the command.
        self._eim_poll_download_failures = 0
        self._eim_poll_last_download_failure = ""
        # SGP.22 §5.6.4: pending profile-state notifications MUST be
        # forwarded to the recipient SM-DP+ via ES9+.HandleNotification
        # before being removed from the eUICC queue. Track whether the
        # most recent _sync_pending_notifications call actually
        # completed the listNotifications round-trip; the console layer
        # reads this to decide whether the post-command auto-clear is
        # safe to run. ``None`` means "no sync attempted in this
        # command", ``True`` means "sync ran and either drained the
        # queue or saw it empty", ``False`` means "sync failed before
        # reaching the queue (notifications must NOT be deleted)".
        self._last_notification_sync_succeeded: Optional[bool] = None
        # Set while a command was asked to leave pending Notifications on
        # the eUICC (EIM-LISTEN notifications=keep): the sync then reads
        # and forwards nothing.
        self._notification_sync_held = False
        # EIM-LISTEN state: an HTTPS listener is up (declared as
        # ipaInjectHttps while it is), the last injected package marked a
        # Profile for a state change, the last one failed in the card work.
        self._inject_https_listening = False
        self._injected_profile_state_change = False
        self._injected_session_suspect = False
        # A Profile state change the eUICC made without an eIM Package (ImmediateEnable, a
        # device-side fallback or rollback): (serial, StateChangeCause) for the next
        # GetEimPackage to report with notifyStateChange (SGP.32 v1.2 §6.3.2.6).
        self._pending_state_change: Optional[tuple[int, int]] = None
        self._state_change_serial = 0
        # Set by the AuthenticateClient step when the RSP Server turned out to be
        # an SM-DS; the flow that sees it stops before PrepareDownload. Reset at
        # the start of every flow.
        self._event_retrieval: Optional[EventRetrievalAnswer] = None
        # True while a profile download trigger runs the flow: an SM-DS answer is
        # then an outcome for the trigger handler to act on. Otherwise the flow
        # raises on it, since its caller asked for a download.
        self._event_retrieval_expected = False
        # True while a profile download trigger runs the flow (SGP.32 v1.2 §3.2.3): the one place
        # this IPA asks for ES10b.ImmediateEnable.
        self._profile_download_trigger_flow = False
        # Whether this flow's AuthenticateServerRequest left the MatchingID out of CtxParams1, read
        # from the bytes sent; only then can the eUICC have granted immediate enabling (§5.9.6).
        self._ctx_params1_without_matching_id = False
        # How many ProfileDownloadTriggerRequests taken from an Event Retrieval
        # answer are being run right now (MAX_EVENT_RETRIEVAL_TRIGGER_DEPTH).
        self._event_retrieval_trigger_depth = 0
        # Why the eIM Package being relayed owes the eIM no eIM Package Result;
        # read and cleared by the poll round.
        self._no_eim_package_result_owed = ""
        # The errorResponse of the running trigger's profileDownloadError (SGP.32 v1.2 §2.11.2.3):
        # the first ES10b error response of the download, as the eUICC sent it. Cleared per flow
        # in _run_flow_for_trigger.
        self._download_error_response = b""

    def run_flow(self, matching_id: str = "", smdp_address: Optional[str] = None) -> None:
        """Execute the full SGP.22 ES2+/ES9+/ES8+ profile download flow for one EID target.

        When the server answers AuthenticateClient as an SM-DS, the flow ends
        there: an Event Retrieval (SGP.22 v3.1 §3.6.2) has no PrepareDownload.
        For a profile download trigger that is an outcome, left in
        ``_event_retrieval`` (``_run_flow_for_trigger``). Any other caller asked
        for a download and gets a RuntimeError that names the Event Records.
        """
        self._event_retrieval = None
        self._ctx_params1_without_matching_id = False
        effective_smdp_address = smdp_address
        if effective_smdp_address is None:
            effective_smdp_address = self.cfg.RSP_SERVER_URL
        # An eIM ProfileDownloadTrigger runs this flow inside run_eim_poll, on
        # the poll's ISD-R channel. The poll still needs that channel for the
        # package result's eimAcknowledgements and its closing notification
        # sync; with it closed they went out on the basic channel, where
        # ISD-R is not selected, and drew '6D00'. Close only a channel this
        # flow opened.
        owns_es10b_channel = int(self._es10b_logical_channel or 0) <= 0

        print("--- IOT / SGP.22 TOOL - RELAY READY ---")
        # Six deterministic phases up front (connect..get-bpp) plus an
        # install phase whose step count is discovered from the BPP.
        # ``_phase_install_package`` retotals the session with the real
        # segment count and advances per segment + one notify-sync step
        # so the footer keeps moving throughout the install rather than
        # sitting at 100 % for the duration of LoadBoundProfilePackage.
        try:
            with progress_session("SGP.22 profile download", total=6) as bar:
                bar.advance("connect")
                self._phase_connect()
                bar.advance("load credentials")
                self._phase_load_credentials()
                bar.advance("initiate authentication")
                auth_seed = self._phase_authentication_seed(
                    matching_id=matching_id,
                    smdp_address=effective_smdp_address,
                )
                bar.advance("authenticate server")
                self._phase_authenticate_server(auth_seed, matching_id=str(auth_seed.get("matching_id") or matching_id))
                bar.advance("prepare download")
                self._phase_prepare_download(smdp_address=effective_smdp_address)
                answered = getattr(self, "_event_retrieval", None)
                if answered is not None:
                    if getattr(self, "_event_retrieval_expected", False) is not True:
                        # Whoever called asked for a download, as every caller but a
                        # trigger handler does: no Profile came of it, and saying so
                        # is this flow's failure, as it was before the answer was read.
                        self._event_retrieval = None
                        raise RuntimeError(self._unexpected_event_retrieval_text(effective_smdp_address, answered))
                    print("\n[*] Sequence completed: the RSP Server answered as an SM-DS, no profile download on this session.")
                    return
                bar.advance("bound profile package")
                bpp_ready = self._phase_get_bound_profile_package(smdp_address=effective_smdp_address)
                try:
                    install_complete = self._phase_install_package(bar)
                except Exception as error:
                    if bpp_ready:
                        self._attempt_install_failure_cleanup(error)
                    raise
                if bpp_ready and install_complete:
                    print("\n[SUCCESS] Sequence Completed.")
                    return
                print("\n[*] Sequence completed without profile installation.")
        finally:
            if owns_es10b_channel:
                self._close_es10b_logical_channel("FLOW")

    def run_eim_poll(
        self,
        matching_id: str = "",
        entry_index: Optional[Union[int, Sequence[int]]] = None,
    ) -> None:
        """Poll the card's eIM entries in drain rounds and relay each package to the eUICC.

        Each round polls every entry still active (one ``_run_single_eim_poll_round``
        each). An entry drops out when its eIM has no package left, when it fails
        (recorded, and the other entries go on) or when the card no longer lists it.
        The sweep ends when no entry is left, when a round relays no package, or at
        the round limit (``EIM_MAX_DRAIN_ROUNDS``, else one more than the entries).

        ``entry_index`` narrows the sweep to one BF55 configuration entry, or
        to that subset when given a sequence of entry indices. ``None`` polls
        every entry the card exposes.
        """
        debug_print("--- IOT / SGP.32 eIM POLL - RELAY READY ---")
        self._last_eim_poll_reached_server = False
        self._eim_poll_download_failures = 0
        self._eim_poll_last_download_failure = ""
        # Poll loop has an unknown number of rounds per configured
        # entry, so the footer runs in indeterminate (spinner) mode
        # and gets re-titled as each entry / round begins.
        try:
            with progress_session("SGP.32 eIM poll") as bar:
                bar.set_status("connect")
                self._phase_connect()
                self.state.card_challenge = b""
                debug_print("[*] eIM poll: skipping GetEuiccChallenge; euiccChallenge will be omitted.")
                entry_indices = self._resolve_eim_poll_entry_indices(entry_index)
                # An eCO in this sweep can add or delete an eIM and shift every
                # later BF55 index, so each attempt looks its entry up by eimId.
                entry_eim_ids = self._eim_ids_for_entry_indices(entry_indices)
                total_entries = len(entry_indices)
                completed_entry_indices: set[int] = set()
                drained_entry_indices: set[int] = set()
                entry_failures: dict[int, tuple[str, str]] = {}
                removed_entries: dict[int, str] = {}
                max_drain_rounds = self._resolve_eim_poll_drain_round_limit(total_entries)
                if total_entries > 1:
                    print(
                        f"[*] eIM poll: {total_entries} configured entry(s); "
                        f"up to {max_drain_rounds} drain round(s)."
                    )
                drain_round = 1
                remaining_entry_indices = list(entry_indices)
                entry_ordinal_map = {
                    idx: ordinal
                    for ordinal, idx in enumerate(entry_indices, start=1)
                }
                while drain_round <= max_drain_rounds:
                    remaining_entry_indices = [
                        current_entry_index
                        for current_entry_index in entry_indices
                        if current_entry_index not in drained_entry_indices
                        and current_entry_index not in entry_failures
                        and current_entry_index not in removed_entries
                    ]
                    if len(remaining_entry_indices) == 0:
                        break
                    bar.set_status(
                        f"drain round {drain_round}, "
                        f"{len(remaining_entry_indices)} active entry(s)"
                    )
                    if total_entries > 1:
                        debug_print(
                            "[*] eIM drain round "
                            f"{drain_round}: {len(remaining_entry_indices)} active "
                            "configured eIM entry(s)."
                        )
                        if len(drained_entry_indices) > 0:
                            debug_print(
                                "[*] eIM drain round "
                                f"{drain_round}: skipping {len(drained_entry_indices)} "
                                "entry(s) that previously returned noEimPackageAvailable(1)."
                            )
                    round_relayed_package_count = 0
                    for current_entry_index in remaining_entry_indices:
                        request = None
                        try:
                            entry_ordinal = entry_ordinal_map.get(
                                current_entry_index, current_entry_index
                            )
                            request = self._build_eim_poll_request(
                                matching_id=matching_id,
                                entry_index=current_entry_index,
                                expected_eim_id=entry_eim_ids.get(current_entry_index, ""),
                            )
                            attempt_label = self._format_eim_poll_attempt_label(
                                drain_round=drain_round,
                                ordinal=entry_ordinal,
                                total_entries=total_entries,
                                entry_index=current_entry_index,
                                request=request,
                            )
                            print(f"[*] eIM poll {attempt_label}: polling.")
                            bar.set_status(
                                f"round {drain_round} · entry {current_entry_index}"
                            )
                            previous_attempt_context = getattr(
                                self, "_current_eim_poll_attempt_context", None
                            )
                            self._current_eim_poll_attempt_context = {
                                "label": attempt_label,
                            }
                            try:
                                outcome = self._run_single_eim_poll_round(request)
                            finally:
                                self._current_eim_poll_attempt_context = previous_attempt_context
                            completed_entry_indices.add(current_entry_index)
                            self._last_eim_poll_reached_server = True
                            round_relayed_package_count += int(
                                outcome.get("packages_relayed", 0) or 0
                            )
                            final_result_code = outcome.get("final_result_code")
                            if bool(outcome.get("polling_complete", False)) and final_result_code is not None:
                                drained_entry_indices.add(current_entry_index)
                            elif int(final_result_code or 0) == 1:
                                drained_entry_indices.add(current_entry_index)
                            self._print_eim_poll_entry_summary(
                                ordinal=entry_ordinal,
                                total_entries=total_entries,
                                entry_index=current_entry_index,
                                request=request,
                                drain_round=drain_round,
                                outcome=outcome,
                            )
                        except EimEntryRemovedError as removed:
                            removed_entries[current_entry_index] = entry_eim_ids.get(current_entry_index, "")
                            print(f"[*] eIM poll config_index={current_entry_index}: {removed}; skipped.")
                        except Exception as error:
                            # A single-entry sweep used to re-raise here,
                            # which aborted the DOWNLOAD command outright on
                            # e.g. a TLS pin mismatch. Record the failure
                            # per-entry instead so the surrounding command
                            # flow (notification sync, auto-clear gating)
                            # can continue and make an informed decision.
                            label_text = self._format_eim_poll_entry_label(
                                current_entry_index,
                                request=request,
                            )
                            error_text = str(error).strip()
                            if total_entries > 1:
                                print(
                                    "[!] eIM entry failed; continuing with next configured "
                                    f"entry: {label_text}"
                                )
                            else:
                                print(
                                    f"[!] eIM entry failed: {label_text}"
                                )
                            if len(error_text) > 0:
                                print(f"    reason: {error_text}")
                            entry_failures[current_entry_index] = (label_text, error_text)
                    remaining_entry_indices = [
                        current_entry_index
                        for current_entry_index in entry_indices
                        if current_entry_index not in drained_entry_indices
                        and current_entry_index not in entry_failures
                        and current_entry_index not in removed_entries
                    ]
                    if len(remaining_entry_indices) == 0:
                        break
                    if round_relayed_package_count <= 0:
                        if total_entries > 1:
                            debug_print(
                                "[*] eIM drain sweep made no additional package progress; "
                                "stopping further drain rounds."
                            )
                        break
                    drain_round += 1
                if drain_round > max_drain_rounds and len(remaining_entry_indices) > 0:
                    print(
                        "[*] eIM drain round limit reached with "
                        f"{len(remaining_entry_indices)} active entry(s) remaining."
                    )
                if len(entry_failures) > 0 or len(removed_entries) > 0:
                    if total_entries > 1:
                        summary = (
                            f"[*] eIM sweep completed with {len(entry_failures)} failed "
                            f"entry(s) and {len(completed_entry_indices)} completed entry(s)"
                        )
                        if len(removed_entries) > 0:
                            summary += (
                                f"; {len(removed_entries)} entry(s) left the card's eIM "
                                "configuration during the sweep"
                            )
                        print(summary + ".")
                        for label_text, error_text in entry_failures.values():
                            if len(error_text) > 0:
                                print(f"    - {label_text}: {error_text}")
                            else:
                                print(f"    - {label_text}")
                        for removed_index, removed_eim_id in removed_entries.items():
                            print(
                                f"    - config_index={removed_index} eimId={removed_eim_id}: "
                                "removed by an eCO, not polled"
                            )
                    # Previously the sweep raised RuntimeError when every
                    # configured entry failed, which surfaced as a single
                    # ``[!] EIM-DOWNLOAD failed`` banner and blocked the
                    # rest of the command flow. The ``_last_eim_poll_reached_server``
                    # flag now carries that signal to the console without
                    # short-circuiting notification sync or other post-flow steps.
            # Sync pending notifications while the logical channel is
            # still open. Closing the channel first would force the
            # notification handler to reopen ISD-R on the basic channel,
            # which is unnecessary churn and triggers spurious STK-mode
            # recovery paths.
            self._sync_pending_notifications()
        finally:
            self._close_es10b_logical_channel("EIM")

    def run_eim_listen(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        max_calls: Optional[int] = None,
        idle_seconds: Optional[float] = None,
        stop: Any = None,
        keep_notifications: bool = False,
        tls_context: Any = None,
    ) -> int:
        """Take injected eIM Packages until stopped; returns the number of calls answered.

        The eIM calls ESipa.TransferEimPackage on this IPA (SGP.32 v1.3
        section 3.1.1.2). Section 5.14.4 says what the IPA does per eIM
        Package; ``SCP11.live.transfer_provider`` carries that rule and the
        limits of this version. The listener is up only while this runs.

        After each package this IPA delivers the pending Notifications to
        their SM-DP+ itself (section 3.3.1 step 17). With *keep_notifications*
        it reads and delivers none: they stay on the eUICC.

        With *tls_context* the listener serves HTTPS, on any *host*, and the
        IpaCapabilities declare ipaInjectHttps while it is up (section 4.1).
        """
        from SCP11.live.transfer_provider import TransferListener, answer_transfer

        debug_print("--- IOT / SGP.32 eIM PACKAGE INJECTION - LISTENING ---")
        listener = None
        self._notification_sync_held = bool(keep_notifications)
        self._inject_https_listening = tls_context is not None
        self._injected_profile_state_change = False
        self._injected_session_suspect = False
        try:
            self._phase_connect()
            eid = self._read_card_eid()
            if len(eid) != 32:
                raise RuntimeError("the eUICC gave no EID, and an injected eIM Package is answered for one")
            self._injected_eim_package_count = 0

            def answer(request: bytes) -> bytes:
                return answer_transfer(
                    request,
                    eid=eid,
                    run_package=self._run_injected_eim_package,
                    remove_acknowledged=self._remove_notification_from_list,
                    log=print,
                )

            listener = TransferListener(answer, host=host, port=port, log=print, tls_context=tls_context,
                                        settle=self._settle_injected_eim_package)
            print(f"[*] eIM package injection: listening on {listener.url} for EID {eid}.")
            if listener.host in ("0.0.0.0", "::"):
                print(f"[*] On the eIM: the address of this host, port {listener.port}, "
                      f"{'HTTPS' if listener.secure else 'HTTP'}.")
            else:
                print(f"[*] On the Local eIM: INJECT {eid} target={listener.url}")
            if listener.secure:
                print("[*] HTTPS: a call is taken only from a client certificate that verifies against client-ca; "
                      "IpaCapabilities declare ipaInjectHttps while this runs.")
            if self._notification_sync_held:
                print("[*] Pending Notifications are left on the eUICC (notifications=keep).")
            try:
                calls = listener.serve(max_calls=max_calls, idle_seconds=idle_seconds, stop=stop)
            except KeyboardInterrupt:
                calls = listener.calls
                print("")
            print(f"[*] eIM package injection: stopped after {calls} call(s).")
            return calls
        finally:
            self._notification_sync_held = False
            self._inject_https_listening = False
            self._injected_profile_state_change = False
            self._injected_session_suspect = False
            if listener is not None:
                listener.close()
            self._close_es10b_logical_channel("EIM")

    def _run_injected_eim_package(self, package_bytes: bytes) -> bytes:
        """Run one injected eIM Package on the card; returns what an EimPackageResult carries for it."""
        self._injected_eim_package_count = int(getattr(self, "_injected_eim_package_count", 0) or 0) + 1
        self._injected_profile_state_change = package_changes_enabled_profile(package_bytes)
        try:
            card_response = self._relay_eim_package_to_card(
                package_bytes,
                poll_round=0,
                package_index=self._injected_eim_package_count,
                source="injected by the eIM",
            )
        except Exception:
            self._injected_profile_state_change = False
            self._injected_session_suspect = True
            raise
        if len(card_response) == 0:
            self._injected_profile_state_change = False
            self._injected_session_suspect = True
            raise RuntimeError("the card returned no eIM Package Result")
        # ProvideEimPackageResult 'BF50' without an eidValue holds the EimPackageResult
        # alone (SGP.32 v1.3 section 6.3.2.7): the same check of the card's answer as on
        # the route where this IPA polls, and the alternative the answer carries.
        provide_result = self._build_provide_eim_package_result_tlv(card_response, package_bytes=package_bytes)
        _tag, eim_package_result, _raw, _next = self._read_tlv(provide_result, 0)
        return eim_package_result

    def _settle_injected_eim_package(self) -> None:
        """Between two calls: give the card the reset the last injected package is waiting for.

        The eUICC completes a PSMO enable or disable "upon reception of the
        Terminal Response or after the RESET" (SGP.32 v1.3 section 3.3.1 step
        8b). This IPA sends no TERMINAL PROFILE, so a card that holds to that sends
        no REFRESH, and a listener that stays up would leave the Profile marked
        until it ends (a REFRESH a card sends anyway is settled after the exchange,
        ``_settle_card_restart``).
        The reset is given here, after the result went back to the eIM, and
        the Notification the state change creates is then delivered like any
        other. A package the card work failed on gets a new card session too.
        """
        changed = self._injected_profile_state_change
        suspect = self._injected_session_suspect
        self._injected_profile_state_change = False
        self._injected_session_suspect = False
        if not changed and not suspect:
            return
        reason = "the Profile state change" if changed else "the failed package"
        reset = getattr(self.apdu_channel, "reset", None)
        if callable(reset) is False:
            print(f"[*] eIM package injection: this card channel has no reset; after {reason} the card session goes on.")
            return
        try:
            reset()
            self._phase_connect_complete = False
            self._es10b_logical_channel = 0
            self._phase_connect()
        except Exception as error:
            # The next package finds out; a session that did not come back is tried again after it.
            self._injected_session_suspect = True
            print(f"[!] eIM package injection: no new card session after {reason}: {error}")
            return
        print(f"[*] eIM package injection: card reset after {reason}; new card session.")
        if changed:
            self._sync_pending_notifications()

    def _resolve_eim_poll_drain_round_limit(self, entry_count: int) -> int:
        default_limit = max(1, int(entry_count) + 1)
        configured_limit = int(
            getattr(self.cfg, "EIM_MAX_DRAIN_ROUNDS", default_limit) or default_limit
        )
        if configured_limit <= 0:
            return default_limit
        return configured_limit

    def _format_eim_poll_entry_label(
        self,
        entry_index: int,
        request: Optional[EimPollRequest] = None,
    ) -> str:
        fqdn = ""
        if request is not None:
            fqdn = str(request.eim_fqdn or "").strip()
        label_parts = [f"config_index={entry_index}"]
        if len(fqdn) > 0:
            label_parts.append(f"eim={fqdn}")
        return " ".join(label_parts)

    def _format_eim_poll_attempt_label(
        self,
        *,
        drain_round: int,
        ordinal: int,
        total_entries: int,
        entry_index: int,
        request: Optional[EimPollRequest],
    ) -> str:
        parts = [f"attempt=drain-{drain_round}"]
        if total_entries > 1:
            parts.append(f"entry={ordinal}/{total_entries}")
        else:
            parts.append("entry=1/1")
        parts.append(self._format_eim_poll_entry_label(entry_index, request=request))
        return " ".join(part for part in parts if len(part) > 0)

    def _print_eim_poll_entry_summary(
        self,
        ordinal: int,
        total_entries: int,
        entry_index: int,
        request: Optional[EimPollRequest],
        drain_round: int,
        outcome: Optional[dict[str, Any]] = None,
    ) -> None:
        # Compact one-liner so the operator can scan drain results at a
        # glance even with the phase/round debug chatter suppressed.
        poll_outcome = dict(outcome or {})
        last_response = getattr(self, "_last_eim_poll_response", None)
        result_text = ""
        package_count = 0
        complete_flag = False
        result_code = poll_outcome.get("final_result_code")
        if last_response is not None:
            package_count = len(getattr(last_response, "euicc_package_list", []) or [])
            complete_flag = bool(getattr(last_response, "polling_complete", False))
            if result_code is None:
                result_code = getattr(last_response, "eim_result_code", None)
        if result_code is not None:
            result_text = describe_sgp32_eim_package_error(int(result_code))
        packages_relayed = int(poll_outcome.get("packages_relayed", 0) or 0)
        attempt_label = self._format_eim_poll_attempt_label(
            drain_round=drain_round,
            ordinal=ordinal,
            total_entries=total_entries,
            entry_index=entry_index,
            request=request,
        )
        suffix_parts: list[str] = []
        if packages_relayed > 0:
            suffix_parts.append(f"processed={packages_relayed} package(s)")
        else:
            suffix_parts.append("nothing to process")
        if len(result_text) > 0:
            suffix_parts.append(f"final={result_text}")
        elif package_count > 0:
            suffix_parts.append(f"final_packages={package_count}")
        if complete_flag:
            suffix_parts.append("complete")
        print(f"[*] eIM poll {attempt_label} -> {', '.join(suffix_parts)}")

    def _run_single_eim_poll_round(self, request: EimPollRequest) -> dict[str, Any]:
        # An indirect download triggered in this round goes to the same eIM.
        self._active_eim_poll_request = request
        poll_round = 1
        pending_response = None
        relayed_package_count = 0
        max_rounds = int(getattr(self.cfg, "EIM_MAX_POLL_ROUNDS", 16) or 16)
        if max_rounds <= 0:
            max_rounds = 16
        while poll_round <= max_rounds:
            if pending_response is None:
                response = self._get_eim_package_reporting_state_change(request)
            else:
                response = pending_response
                pending_response = None
            self._log_eim_poll_round(response, poll_round)
            if len(response.transaction_id) > 0:
                request.transaction_id = response.transaction_id

            if len(response.euicc_package_list) == 0:
                if response.eim_result_code == 1:
                    debug_print("[*] eIM returned noEimPackageAvailable.")
                elif response.eim_result_code == 127:
                    raise RuntimeError(
                        "eIM GetEimPackage failed with undefinedError(127); "
                        "live endpoint accepted the request family but did not return any packages."
                    )
                clear_ack = getattr(self.cfg, "EIM_CLEAR_ACK_ON_NO_PACKAGE", False)
                if clear_ack:
                    clear_request = copy.deepcopy(request)
                    if len(response.transaction_id) > 0:
                        clear_request.transaction_id = response.transaction_id
                    err_hex = getattr(
                        self.cfg, "EIM_CLEAR_ACK_GENERIC_ERROR_HEX", ""
                    ).strip().replace(" ", "")
                    clear_payload = b""
                    if len(err_hex) > 0:
                        try:
                            clear_payload = bytes.fromhex(err_hex)
                        except ValueError:
                            clear_payload = b""
                    else:
                        clear_payload = self._build_provide_eim_package_result_error_tlv(127)
                    clear_request.euicc_package_result = ""
                    clear_request.raw_body = clear_payload
                    debug_print(
                        "[*] Sending eIM clear ack (no packages)"
                        + (" with ProvideEimPackageResult error" if len(clear_payload) > 0 else "")
                        + " to close transaction."
                    )
                    provide_response = self._provide_eim_package_result(clear_request)
                    normalized_response = self._coerce_eim_poll_response(provide_response)
                    if self._has_eim_poll_follow_up(normalized_response):
                        pending_response = normalized_response
                        poll_round += 1
                        continue
                if response.polling_complete:
                    debug_print("[+] eIM package exchange completed.")
                    return {
                        "packages_relayed": relayed_package_count,
                        "final_result_code": response.eim_result_code,
                        "polling_complete": True,
                    }
                if response.retry_after_seconds > 0:
                    # Server-supplied: clamp so a misbehaving eIM cannot stall
                    # each of the bounded poll rounds for an unbounded time.
                    time.sleep(min(int(response.retry_after_seconds), 300))
                poll_round += 1
                continue

            follow_up_response = None
            completion_response = response
            continue_after_acknowledgement = False
            for package_index, package_text in enumerate(response.euicc_package_list, start=1):
                package_bytes = self._decode_string_payload(package_text)
                if len(package_bytes) == 0:
                    raise RuntimeError(
                        f"eIM package {package_index} in poll round {poll_round} was empty after decode."
                    )
                previous_eim_poll_request = getattr(self, "_current_eim_poll_request", None)
                self._current_eim_poll_request = request
                try:
                    card_response = self._relay_eim_package_to_card(
                        package_bytes,
                        poll_round=poll_round,
                        package_index=package_index,
                    )
                finally:
                    self._current_eim_poll_request = previous_eim_poll_request
                relayed_package_count += 1
                if len(card_response) == 0:
                    not_owed = str(getattr(self, "_no_eim_package_result_owed", "") or "")
                    self._no_eim_package_result_owed = ""
                    if len(not_owed) > 0:
                        # SGP.32 v1.3 §3.9.2.2 ends with the eIM's AuthenticateClient
                        # answer (step 14): the IPA asks for the next package (§3.1.1.1).
                        print(
                            f"[*] No eIM Package Result for package {package_index} in poll round {poll_round}: "
                            f"{not_owed}."
                        )
                        continue_after_acknowledgement = True
                        continue
                    raise RuntimeError("eIM package exchange requires a card package result, but the last relay response was empty.")
                provide_result = self._build_provide_eim_package_result_tlv(
                    card_response,
                    eid=request.eid,
                    request=request,
                    package_bytes=package_bytes,
                )
                provide_request = copy.deepcopy(request)
                provide_request.euicc_package_result = ""
                provide_request.raw_body = provide_result
                if len(response.transaction_id) > 0:
                    provide_request.transaction_id = response.transaction_id
                if card_response.startswith(bytes.fromhex("BF54")):
                    # SGP.32 v1.3 §3.2.3.1 step 13: a ProfileDownloadTriggerResult goes
                    # to the eIM by ESipa.HandleNotification, which has no response
                    # (§6.3.2.4) and draws no eimAcknowledgements (§3.3.1 step 14).
                    # The IPA then asks for the next package (§3.1.1.1).
                    provide_request.raw_body = self._wrap_tlv(bytes.fromhex("BF3D"), provide_result)
                    print(
                        "[*] Sending ProfileDownloadTriggerResult to the eIM (ESipa.HandleNotification) "
                        f"for package {package_index} in poll round {poll_round}."
                    )
                    self._handle_notification_esipa(provide_request)
                    continue_after_acknowledgement = True
                    continue
                print(
                    f"[*] Sending eIM package result to server for package {package_index} "
                    f"in poll round {poll_round}."
                )
                provide_response = self._provide_eim_package_result(provide_request)
                normalized_response = self._coerce_eim_poll_response(provide_response)
                completion_response = normalized_response
                if self._has_eim_poll_follow_up(normalized_response):
                    follow_up_response = normalized_response
                    continue
                if self._should_continue_polling_after_provide_eim_acknowledgement(
                    normalized_response
                ):
                    continue_after_acknowledgement = True

            poll_round += 1
            if follow_up_response is not None:
                pending_response = follow_up_response
                continue
            if continue_after_acknowledgement:
                debug_print(
                    "[*] ProvideEimPackageResult completed without a terminal "
                    "GetEimPackage result; requesting any remaining queued packages."
                )
                continue
            if completion_response.polling_complete:
                debug_print("[+] eIM package exchange completed.")
                return {
                    "packages_relayed": relayed_package_count,
                    "final_result_code": completion_response.eim_result_code,
                    "polling_complete": True,
                }
            if completion_response.retry_after_seconds > 0:
                time.sleep(completion_response.retry_after_seconds)
        raise RuntimeError("eIM package exchange exceeded maximum follow-up rounds without completion.")

    def _log_eim_poll_round(self, response: EimPollResponse, poll_round: int) -> None:
        self._last_eim_poll_response = response
        debug_print(
            f"[*] eIM poll round {poll_round}: "
            f"packages={len(response.euicc_package_list)} complete={response.polling_complete}"
        )
        if len(response.transaction_id) > 0:
            debug_print(f"[*] eIM transactionId: {response.transaction_id}")
        if response.eim_result_code is not None:
            debug_print(
                "[*] GetEimPackage result code: "
                f"{describe_sgp32_eim_package_error(int(response.eim_result_code))} [SGP.32]"
            )

    def _phase_connect(self) -> None:
        _print_trace_note("Phase: Connect", heading=True)
        self._use_stk_mode_for_es10b_store_data = False
        if self._phase_connect_complete:
            # The one-time init APDUs (TERMINAL CAPABILITY) have already
            # been sent. If a logical channel was established, just
            # re-SELECT ISD-R on it. If the bootstrap failed on a
            # previous attempt, retry it now -- the card state may have
            # changed (e.g. after a profile state transition or transport
            # reconnection) and the logical channel may succeed now.
            if self._es10b_logical_channel > 0:
                self._select_isd_r_on_channel(
                    self._es10b_logical_channel,
                    "INIT: SELECT ISD-R",
                )
                return
            # Logical channel bootstrap was not attempted or failed
            # previously. Retry it now if enabled.
            if self._logical_es10b_enabled():
                self._bootstrap_es10b_logical_channel()
                if self._es10b_logical_channel > 0:
                    return
            # Still no logical channel -- fall back to basic.
            self._select_isd_r("INIT: SELECT ISD-R")
            return
        # Fresh init: reset per-flow state and start the one-time
        # handshake (TERMINAL CAPABILITY + logical channel bootstrap).
        self._es10b_logical_channel = 0
        # TS 102 221 v18.4 §11.1.19 TERMINAL CAPABILITY: declare eUICC support
        # (tags '83' and '84', TERMINAL_CAPABILITY_LPAD_IPAD) on the very first call. Some eUICC stacks gate ES10
        # STORE DATA on the eUICC bit and latch the first TERMINAL
        # CAPABILITY they receive.
        try:
            self.apdu_channel.send(
                TERMINAL_CAPABILITY_LPAD_IPAD,
                "INIT: TERMINAL CAPABILITY",
            )
        except IOError:
            pass
        # Open a logical channel and SELECT ISD-R on it FIRST, before
        # ISD-R is ever selected on the basic channel. Selecting ISD-R
        # on the basic channel first binds the AID to channel 0 and
        # causes subsequent MANAGE CHANNEL OPEN + SELECT ISD-R on the
        # supplementary channel to fail with 6999 (command not allowed).
        # When the logical-channel bootstrap succeeds, all ES10b traffic
        # uses that channel. Fall back to basic channel only when the
        # bootstrap is disabled by configuration or the card refuses.
        self._bootstrap_es10b_logical_channel()
        # If no logical channel is active (bootstrap disabled or failed),
        # select ISD-R on the basic channel as a fallback.
        if self._es10b_logical_channel == 0:
            self._select_isd_r("INIT: SELECT ISD-R")
        self._phase_connect_complete = True

    def _select_isd_r(self, log_name: str) -> None:
        select_apdu = b"\x00\xA4\x04\x00" + bytes([len(self.cfg.AID_ISD_R)]) + self.cfg.AID_ISD_R
        self.apdu_channel.send(select_apdu, log_name)

    def _select_isd_r_on_channel(self, channel_number: int, log_name: str) -> None:
        # TS 102 221 v18.4 clause 10.1.1: '0X' for channels 0 to 3, '4X' for 4 to 19.
        cla = cla_for_logical_channel(channel_number, base=0x00)
        select_apdu = bytes([cla, 0xA4, 0x04, 0x00, len(self.cfg.AID_ISD_R)]) + self.cfg.AID_ISD_R
        self.apdu_channel.send(select_apdu, log_name)

    def _logical_es10b_enabled(self) -> bool:
        return bool(getattr(self.cfg, "ES10B_USE_LOGICAL_CHANNEL", False))

    def _current_es10b_store_data_cla(self) -> int:
        active_channel = int(self._es10b_logical_channel or 0)
        if active_channel <= 0:
            return 0x80
        return cla_for_logical_channel(active_channel, base=0x80)

    def _bootstrap_es10b_logical_channel(self) -> None:
        if self._logical_es10b_enabled() is False:
            return

        # TERMINAL CAPABILITY is now sent once at ``_phase_connect`` with
        # the minimal eUICC-support body. Re-issuing it here would be a
        # duplicate per TS 102 221 §11.1.19, which strict eUICC stacks
        # reject; bootstrap proceeds straight to MANAGE CHANNEL.
        active_channel = 0
        try:
            open_response = self.apdu_channel.send(
                bytes.fromhex("0070000000"),
                "INIT: OPEN LOGICAL CHANNEL",
            )
            if len(open_response) == 0:
                raise RuntimeError("Logical channel open did not return a channel number.")
            active_channel = int(open_response[0])
            if active_channel <= 0 or active_channel > 19:
                raise RuntimeError(f"Unsupported logical channel returned by card: {active_channel}")

            self._select_isd_r_on_channel(active_channel, f"INIT: SELECT ISD-R CH{active_channel}")
            # Keep STATUS on the basic channel. Some eUICC stacks accept
            # SELECT ISD-R on the supplementary channel for ES10b traffic
            # but reject the GP STATUS CLA with logical-channel bits set.
            try:
                self.apdu_channel.send(
                    bytes.fromhex("80F2000C00"),
                    "INIT: STATUS CH0",
                )
            except Exception as error:
                _print_trace_note(f"ES10b logical channel bootstrap: STATUS on CH0 skipped ({error}).")
            self._es10b_logical_channel = active_channel
            _print_trace_note(f"ES10b logical channel active: CH{active_channel}.")
        except Exception as error:
            if 0 < active_channel <= 19:
                try:
                    close_apdu = bytes([0x00, 0x70, 0x80, active_channel & 0xFF, 0x00])
                    self.apdu_channel.send(
                        close_apdu,
                        f"INIT: CLOSE LOGICAL CHANNEL {active_channel} AFTER FAILED BOOTSTRAP",
                    )
                except Exception as close_error:
                    _print_trace_note(
                        "ES10b logical channel bootstrap: "
                        f"failed to close CH{active_channel} after bootstrap error ({close_error})."
                    )
            self._es10b_logical_channel = 0
            _print_trace_note(f"ES10b logical channel bootstrap unavailable ({error}); continuing on basic channel.")

    def _close_es10b_logical_channel(self, log_scope: str) -> None:
        active_channel = int(self._es10b_logical_channel or 0)
        self._es10b_logical_channel = 0
        if active_channel <= 0:
            return
        try:
            close_apdu = bytes([0x00, 0x70, 0x80, active_channel & 0xFF, 0x00])
            self.apdu_channel.send(close_apdu, f"{log_scope}: CLOSE LOGICAL CHANNEL {active_channel}")
        except Exception:
            return

    @staticmethod
    def _should_retry_with_stk_bootstrap(error: Exception) -> bool:
        # SGP.22 §5.7.10 ListNotifications and §5.7.13 GetEUICCInfo can
        # both surface 6985 / 6E00 / 6881 / 6882 when the card's logical
        # channel binding or proactive-UICC state for ISD-R has been
        # invalidated by a profile state change (EnableProfile /
        # DisableProfile / DeleteProfile). These status words are
        # recoverable by priming the active channel or reopening ISD-R on
        # a fresh logical channel.
        error_text = str(error).upper()
        if "6985" in error_text:
            return True
        if "6E00" in error_text:
            return True
        if "6881" in error_text:
            return True
        if "6882" in error_text:
            return True
        return False

    @staticmethod
    def _build_es10b_store_data_apdu(
        payload: bytes,
        p1: int = 0x91,
        p2: int = 0x00,
        cla: int = 0x80,
    ) -> bytes:
        """ES10b STORE DATA as the case 4 command it is: Lc, the request, Le '00'.

        GSMA SGP.22 v3.1 clause 5.7.2 Table 47 codes Le '00' for every ES10x
        STORE DATA (P1 b1 set: case 4). Without it the command is case 3 (TS
        102 221 v18.4 Table 10.2) and a T=1 card may return its status alone.
        """
        payload_length = len(payload)
        if payload_length > 0xFF:
            raise ValueError("ES10b StoreData payload exceeds short APDU length; use block chaining.")
        apdu = bytes([cla & 0xFF, 0xE2, p1 & 0xFF, p2 & 0xFF, payload_length]) + payload
        if p1 & 0x01:
            apdu += b"\x00"
        return apdu

    def _send_es10b_store_data_with_stk_mode(
        self,
        payload: bytes,
        log_name: str,
        error: Optional[Exception] = None,
        card_session_restarted: bool = False,
    ) -> bytes:
        # STK-mode last-resort path: cold-reset the transport, replay
        # the TS 102 221 §11.1.19 TERMINAL CAPABILITY and
        # TS 102 223 v18.3 §5.1 TERMINAL PROFILE handshake on the basic
        # channel, drain any pending proactive commands queued by the
        # newly-active profile's STK applets (TS 102 223 §6), then
        # dispatch the StoreData with CLA=0x80.
        #
        # ETSI TS 102 221 §10.1.1 reserves the low nibble of an 8X CLA
        # for the active logical channel. The previous implementation
        # used CLA=0x81 here, but no MANAGE CHANNEL OPEN was issued in
        # this branch -- channel 1 does not exist. Several eUICC OSes
        # interpret a channel selector for a non-open channel as an
        # attempt to start GP secure messaging and reject the APDU
        # with 6882 (ISO 7816-4 §5.1.5: secure messaging not
        # supported). Sending on CLA=0x80 keeps the dispatch on the
        # basic channel where ISD-R was just SELECTed.
        print(f"[*] {log_name}: entering STK mode bootstrap.")
        # The flag is sticky across the cascade: an earlier rung may have
        # power-cycled the card already, and the session it started is
        # just as new as one this rung would start.
        card_session_restarted = (
            self._reset_apdu_channel_for_recovery(log_name, "STK mode", error)
            or card_session_restarted
        )
        self.apdu_channel.send(
            TERMINAL_CAPABILITY_LPAD_IPAD,
            f"{log_name} [STK MODE TERMINAL CAPABILITY]",
        )
        self._select_isd_r(f"{log_name} [STK MODE SELECT ISD-R]")
        # TERMINAL PROFILE belongs to the start of a card session
        # (TS 102 223 v18.3 §5.1). It is sent here only when the reset above
        # actually began one: on a session that is still alive it would
        # restart the toolkit negotiation the STK bring-up already
        # completed. It is the toolchain's one profile, which claims
        # every facility; the proactive commands a toolkit card answers
        # it with are drained before ES10b goes out.
        if card_session_restarted:
            self._drain_proactive_after_terminal_profile(
                terminal_profile_apdu(),
                f"{log_name} [STK MODE TERMINAL PROFILE]",
            )
        response = self.apdu_channel.send(
            self._build_es10b_store_data_apdu(payload, cla=0x80),
            f"{log_name} [STK MODE BASIC]",
        )
        self._use_stk_mode_for_es10b_store_data = True
        return response

    _CARD_STATUS_WORD_PATTERN = re.compile(r"APDU FAILED:\s*[0-9A-F]{4}")

    @classmethod
    def _is_card_status_word_rejection(cls, error: Exception) -> bool:
        # The transport raises ``APDU Failed: XXXX`` only after the card
        # answered with a status word, and nothing else in the tree
        # produces that text.
        return cls._CARD_STATUS_WORD_PATTERN.search(str(error).upper()) is not None

    @classmethod
    def _is_transport_link_failure(cls, error: Exception) -> bool:
        # Positive evidence that the link, not the card, failed:
        # ``CardConnection.transmit`` is called unguarded, so pyscard's
        # own exceptions reach here unwrapped, and the transport's two
        # hand-rolled link errors both name PC/SC. Anything else -- a
        # status word, or a protocol complaint such as a MANAGE CHANNEL
        # that returned no channel number -- came from a card that is
        # still talking, and power-cycling it would end a session that
        # was never broken.
        if cls._is_card_status_word_rejection(error):
            return False
        if (type(error).__module__ or "").startswith("smartcard."):
            return True
        return "PC/SC" in str(error)

    def _reset_apdu_channel_for_recovery(
        self,
        log_name: str,
        attempt_label: str,
        error: Optional[Exception] = None,
    ) -> bool:
        # The reset unpowers the card (SCARD_UNPOWER_CARD) and reconnects,
        # which ends the card session: the proactive/STK state, the
        # TS 102 221 §11.1.19 TERMINAL CAPABILITY latch, the supplementary
        # logical channels, the selected AID, and any live ES8+/RSP
        # session go with it. That is the right response to a dead link
        # and the wrong response to a card that answered -- a status word
        # means the transport is healthy and the command was declined, so
        # power-cycling fixes nothing and costs the session. A card that
        # REFRESHed out from under the flow does not answer at all; it
        # raises out of PC/SC, which is what still reaches the reset here.
        #
        # Returns True only when the card was actually power-cycled, so
        # callers can tell a new card session from a continuing one.
        if error is None or self._is_transport_link_failure(error) is False:
            debug_print(
                f"[*] {log_name}: {attempt_label} recovery keeps the card powered "
                "(no transport fault; the card is still answering)."
            )
            return False
        reset = getattr(self.apdu_channel, "reset", None)
        if callable(reset) is False:
            return False
        try:
            reset()
        except Exception as reset_error:
            debug_print(f"[*] {log_name}: {attempt_label} recovery reset skipped ({reset_error}).")
            return False
        self._phase_connect_complete = False
        self._es10b_logical_channel = 0
        return True

    def _send_es10b_store_data_on_active_channel_after_stk_prime(
        self,
        payload: bytes,
        log_name: str,
    ) -> bytes:
        active_channel = int(self._es10b_logical_channel or 0)
        if active_channel <= 0 or active_channel > 19:
            raise RuntimeError("No active ES10b logical channel is available for recovery.")
        self._prime_recovery_channel_for_es10b(log_name)
        recovery_apdu = self._build_es10b_store_data_apdu(
            payload,
            cla=cla_for_logical_channel(active_channel, base=0x80),
        )
        return self.apdu_channel.send(
            recovery_apdu,
            f"{log_name} [ACTIVE CH{active_channel}]",
        )

    def _send_es10b_store_data_on_recovery_channel(
        self,
        payload: bytes,
        log_name: str,
    ) -> bytes:
        # Fresh MANAGE CHANNEL OPEN + SELECT ISD-R on the new channel,
        # then STATUS / TERMINAL PROFILE so eUICC stacks that gate
        # ES10b on the proactive-UICC handshake (TS 102 223 v18.3 §5.1) drop
        # their 6985 ``conditions of use not satisfied'' guard. Without
        # the TERMINAL PROFILE step some commercial eUICC OSes reject
        # BF28 on a freshly-opened channel even after a clean
        # SELECT ISD-R. The handshake calls are wrapped in best-effort
        # try/except so cards that have already accepted a session-
        # global TERMINAL PROFILE can ignore the duplicate.
        # ETSI TS 102 221 §11.1.17 governs MANAGE CHANNEL semantics;
        # the recovery channel is closed in finally so we do not leak
        # supplementary channels.
        open_response = self.apdu_channel.send(
            bytes.fromhex("0070000000"),
            f"{log_name} [OPEN LOGICAL CHANNEL]",
        )
        if len(open_response) == 0:
            raise RuntimeError("Logical channel open did not return a channel number.")
        channel_number = int(open_response[0])
        if channel_number <= 0 or channel_number > 19:
            raise RuntimeError(f"Unsupported logical channel returned by card: {channel_number}")
        try:
            self._select_isd_r_on_channel(channel_number, f"{log_name} [SELECT ISD-R CH{channel_number}]")
            self._prime_recovery_channel_for_es10b(log_name)
            recovery_apdu = self._build_es10b_store_data_apdu(
                payload,
                cla=cla_for_logical_channel(channel_number, base=0x80),
            )
            return self.apdu_channel.send(recovery_apdu, f"{log_name} [CH{channel_number}]")
        finally:
            try:
                close_apdu = bytes([0x00, 0x70, 0x80, channel_number & 0xFF, 0x00])
                self.apdu_channel.send(
                    close_apdu,
                    f"{log_name} [CLOSE LOGICAL CHANNEL {channel_number}]",
                )
            except Exception:
                pass

    def _prime_recovery_channel_for_es10b(self, log_name: str) -> None:
        # Re-declare the two pieces of session state a recovery channel
        # may be missing:
        #
        # 1. TERMINAL CAPABILITY (TS 102 221 §11.1.19) -- declares
        #    eUICC support (tag 84). Several eUICC OSes latch the eUICC
        #    bit on this command and gate ES10b on it; if a transport
        #    reset cleared the latch, ES10b comes back 6985 (conditions
        #    of use not satisfied) until it is replayed.
        # 2. STATUS (TS 102 221 §11.1.2) -- refreshes the
        #    card manager view on the basic channel. Some eUICC stacks
        #    reject GP STATUS when the logical-channel bits are set.
        #
        # TERMINAL PROFILE is deliberately NOT replayed here. This rung
        # runs on a card session that is still alive and answering, and
        # TS 102 223 v18.3 §5.1 scopes TERMINAL PROFILE to the start of a card
        # session: re-sending one mid-session re-declares the terminal's
        # capabilities, and the minimal body this ladder used to send is
        # narrower than the profile the STK bring-up negotiates, so a
        # card that accepted it would silently lose proactive features.
        # The STK-mode rung still sends one, but only after a reset has
        # actually started a new card session.
        #
        # Both are sent best-effort: neither changes what the card can
        # do, so a stack that rejects the duplicate with 6D00 / 6E00 /
        # 6985 costs nothing, and the ES10b retry below surfaces the
        # real error if the card still refuses.
        try:
            self.apdu_channel.send(
                TERMINAL_CAPABILITY_LPAD_IPAD,
                f"{log_name} [TERMINAL CAPABILITY]",
            )
        except Exception as terminal_capability_error:
            debug_print(
                f"[*] {log_name}: TERMINAL CAPABILITY skipped "
                f"({terminal_capability_error})."
            )
        try:
            self.apdu_channel.send(
                bytes.fromhex("80F2000C00"),
                f"{log_name} [STATUS CH0]",
            )
        except Exception as status_error:
            debug_print(f"[*] {log_name}: STATUS on CH0 skipped ({status_error}).")

    def _drain_proactive_after_terminal_profile(
        self, terminal_profile_apdu: bytes, log_name: str
    ) -> None:
        # Send TERMINAL PROFILE and drain any pending proactive UICC
        # commands (TS 102 223 §6) by acknowledging each with a
        # ``command performed successfully`` TERMINAL RESPONSE.
        #
        # The PCSC / Relay channel's send() auto-handler only knows
        # how to acknowledge REFRESH; non-REFRESH proactive commands
        # (SET UP MENU registered by an STK applet on the newly-
        # active profile, POLLING OFF, DISPLAY TEXT) get raised back
        # to the orchestrator and the proactive cycle stays open on
        # the card. ES10b then returns 6985 ``conditions of use not
        # satisfied'' until the cycle is closed. This helper goes
        # through raw exchange() so it can ack any command type and
        # free the card for the next ES10b request.
        #
        # When exchange() is not exposed (test stubs that only mock
        # send()), fall back to send() so the existing test fixtures
        # continue to work.
        exchange = getattr(self.apdu_channel, "exchange", None)
        if not callable(exchange):
            try:
                self.apdu_channel.send(terminal_profile_apdu, log_name)
            except Exception as terminal_profile_error:
                debug_print(
                    f"[*] {log_name}: TERMINAL PROFILE skipped "
                    f"({terminal_profile_error})."
                )
            return
        try:
            _, sw1, sw2 = exchange(terminal_profile_apdu, log_name)
        except Exception as terminal_profile_error:
            debug_print(
                f"[*] {log_name}: TERMINAL PROFILE skipped "
                f"({terminal_profile_error})."
            )
            return
        channel = self.apdu_channel

        def owe_reset() -> None:
            # TS 102 223 V18.3 §6.4.7 "UICC Reset" and §6.4.45 "UICC Platform Reset": no
            # TERMINAL RESPONSE; the next ES10b exchange settles the reset
            # (_settle_card_restart).
            if hasattr(type(channel), "card_restart_owed"):
                channel.card_restart_owed = "UICC Reset"

        drain_count = 0
        while sw1 == 0x91 and sw2 > 0 and drain_count < 8:
            try:
                fetch_data, fetch_sw1, fetch_sw2 = exchange(
                    bytes([0x80, 0x12, 0x00, 0x00, sw2]),
                    f"{log_name} [FETCH proactive #{drain_count + 1}]",
                )
            except Exception as fetch_error:
                debug_print(
                    f"[*] {log_name}: FETCH on proactive cycle "
                    f"#{drain_count + 1} failed ({fetch_error}); aborting drain."
                )
                return
            if fetch_sw1 != 0x90 or fetch_sw2 != 0x00:
                debug_print(
                    f"[*] {log_name}: FETCH on proactive cycle "
                    f"#{drain_count + 1} returned "
                    f"{fetch_sw1:02X}{fetch_sw2:02X}; aborting drain."
                )
                return
            try:
                _action, sw1_answer, sw2_answer = answer_proactive_command(
                    exchange,
                    fetch_data,
                    f"{log_name} [proactive #{drain_count + 1}]",
                    on_uicc_reset=owe_reset,
                    on_lsi_session_request=getattr(channel, "on_lsi_session_request", None),
                    on_platform_reset=getattr(channel, "on_platform_reset", None) or owe_reset,
                    lsi_reachable=getattr(channel, "lsi_reachable", None),
                    terminal_response_label=f"{log_name} [TERMINAL RESPONSE proactive #{drain_count + 1}]",
                    announce=debug_print,
                )
            except Exception as tr_error:
                debug_print(
                    f"[*] {log_name}: TERMINAL RESPONSE on proactive cycle "
                    f"#{drain_count + 1} failed ({tr_error})."
                )
                return
            if sw1_answer is None or sw2_answer is None:
                return
            sw1, sw2 = sw1_answer, sw2_answer
            drain_count += 1
        if drain_count > 0:
            debug_print(
                f"[*] {log_name}: drained {drain_count} proactive command(s) "
                f"after TERMINAL PROFILE."
            )

    def _send_es10b_store_data(
        self,
        payload: bytes,
        log_name: str,
        *,
        allow_stk_retry: bool = False,
    ) -> bytes:
        response = self._send_es10b_store_data_unsettled(payload, log_name, allow_stk_retry=allow_stk_retry)
        self._settle_card_restart(log_name)
        return response

    def _settle_card_restart(self, log_name: str) -> bool:
        """Bring the card session up again after a REFRESH that ended it; True when one did.

        The answer the card gave before its REFRESH stands. A REFRESH in UICC Reset mode
        is owed a reset instead of a TERMINAL RESPONSE, and after eUICC Profile State
        Change the card has closed every logical channel but 0 and is back in the state
        after ATR (TS 102 223 V18.3 §6.4.7); the transport records which
        (``card_restart_owed``). Here it gives the reset, forgets the logical channel and
        runs the connect phase again, declaration included, before the next ES10b
        command: the eIM Package Result, the Notification sync and the next package of
        the poll go to a card that can take them. A card may send such a REFRESH to this
        IPA although it sends no TERMINAL PROFILE: one answered an enable with a UICC
        Reset and then refused its supplementary logical channel with '68 81'.
        """
        settle = getattr(self.apdu_channel, "settle_card_restart", None)
        if callable(settle) is False:
            return False
        owed = settle(log_name)
        if isinstance(owed, str) is False or len(owed) == 0:
            return False
        self._phase_connect_complete = False
        self._es10b_logical_channel = 0
        self._phase_connect()
        return True

    def _send_es10b_store_data_unsettled(
        self,
        payload: bytes,
        log_name: str,
        *,
        allow_stk_retry: bool = False,
    ) -> bytes:
        if self._use_stk_mode_for_es10b_store_data:
            return self._send_es10b_store_data_with_stk_mode(payload, log_name)
        apdu = self._build_es10b_store_data_apdu(
            payload,
            cla=self._current_es10b_store_data_cla(),
        )
        try:
            return self.apdu_channel.send(apdu, log_name)
        except Exception as error:
            if allow_stk_retry is False or self._should_retry_with_stk_bootstrap(error) is False:
                raise
            active_channel = int(self._es10b_logical_channel or 0)
            active_channel_error = None
            if active_channel > 0:
                debug_print(
                    f"[*] {log_name} failed ({error}); priming active "
                    f"logical channel {active_channel} and retrying."
                )
                try:
                    return self._send_es10b_store_data_on_active_channel_after_stk_prime(
                        payload,
                        log_name,
                    )
                except Exception as active_error:
                    active_channel_error = active_error
                    debug_print(
                        f"[*] {log_name} failed on active logical channel recovery "
                        f"({active_error}); reopening ISD-R on a fresh logical channel."
                    )
            else:
                debug_print(
                    f"[*] {log_name} failed ({error}); reopening ISD-R on a fresh "
                    f"logical channel and retrying."
                )
            card_session_restarted = self._reset_apdu_channel_for_recovery(
                log_name,
                "logical channel",
                error,
            )
            if card_session_restarted:
                # Only a power cycle actually destroys the channel. Without
                # one, CH<n> is still open on the card with ISD-R selected,
                # and forgetting it would send every later ES10b command to
                # the basic channel -- where ISD-R may not be selected at
                # all. The recovery rung below opens its own channel and
                # closes it again, so the cached one stays valid either way.
                self._es10b_logical_channel = 0
            try:
                return self._send_es10b_store_data_on_recovery_channel(payload, log_name)
            except Exception as logical_error:
                debug_print(
                    f"[*] {log_name} failed on logical channel recovery ({logical_error}); "
                    f"falling back to STK mode."
                )
                try:
                    return self._send_es10b_store_data_with_stk_mode(
                        payload,
                        log_name,
                        logical_error,
                        card_session_restarted=card_session_restarted,
                    )
                except Exception as stk_mode_error:
                    active_error_text = ""
                    if active_channel_error is not None:
                        active_error_text = f"; active channel retry failed: {active_channel_error}"
                    raise RuntimeError(
                        f"{log_name} failed ({error}){active_error_text}; logical channel retry failed: "
                        f"{logical_error}; STK mode retry failed: {stk_mode_error}"
                    ) from stk_mode_error

    @staticmethod
    def _is_notification_list_empty_status_word(error: Exception) -> bool:
        """
        ``6A88`` is ``SW_REFERENCED_DATA_NOT_FOUND``. Some eUICC vendors
        return it from a notification-list read when the pending queue is
        empty rather than the empty list the spec suggests. Treat it as a
        synonymous ``empty list`` marker so the rest of the DOWNLOAD flow
        does not surface a phantom error.
        """
        error_text = str(error).upper()
        return "6A88" in error_text

    @staticmethod
    def _empty_notification_metadata_list() -> bytes:
        """SGP.22 §5.7.10 ListNotificationsResponse with an empty
        notificationMetadataList -- the canonical ``queue is empty``
        answer. The BF2B paths return this rather than an empty buffer so
        an empty queue is never indistinguishable from an unreadable one.
        """
        return bytes.fromhex("BF2802A000")

    @staticmethod
    def _should_probe_retrieve_notifications_list(error: Exception) -> bool:
        # An SGP.32 ISD-R exposes RetrieveNotificationsList (BF2B) and no
        # ListNotification (BF28) at all -- see the ES10b row of the
        # SGP.32 §5.1 function table -- so an IoT eUICC can reject BF28
        # outright while ES10b itself is healthy. The same status words
        # also appear when a profile state change invalidated the channel
        # binding. The BF2B probe in the fallback, not the status word,
        # decides which of the two happened.
        error_text = str(error).upper()
        for status_word in ("6985", "6E00", "6A88", "6A81", "6881", "6882"):
            if status_word in error_text:
                return True
        return False

    def _list_pending_notifications_with_context_recovery(self) -> bytes:
        log_name = "DOWNLOAD: ListNotifications"
        if self._es10b_list_notifications_unsupported:
            return self._list_pending_notifications_via_retrieve_fallback(None)
        try:
            return self._send_es10b_store_data(bytes.fromhex("BF2800"), log_name)
        except Exception as error:
            if self._should_probe_retrieve_notifications_list(error):
                return self._list_pending_notifications_via_retrieve_fallback(error)
            raise

    def _list_pending_notifications_via_retrieve_fallback(
        self,
        primary_error: Optional[Exception],
    ) -> bytes:
        # Rebuild the BF28 NotificationMetadataList from a BF2B
        # RetrieveNotificationsList response (SGP.22 §5.7.12 /
        # SGP.32 §5.9.11) so an eUICC carrying only the SGP.32 ES10b
        # function set still surfaces its pending queue to the forwarder.
        #
        # The first BF2B goes out on the untouched channel with the
        # session-recovery ladder disabled, which separates the two causes
        # a BF28 rejection can have. If BF2B answers, ES10b is healthy and
        # BF28 alone is missing: the card is latched as such and no further
        # BF28 is sent this session. Only when BF2B is refused as well is
        # the session itself suspect, and only then may the ladder run --
        # it cold-resets the card, which during an eIM poll destroys the
        # proactive session, the logical channels and the eUICC's own
        # ES10b state.
        log_name = "DOWNLOAD: RetrieveNotificationsList (BF28 fallback)"
        if primary_error is not None:
            debug_print(
                f"[*] DOWNLOAD: ListNotifications rejected ({primary_error}); "
                "falling back to RetrieveNotificationsList (BF2B)."
            )
        try:
            bf2b_response = self._send_es10b_store_data(bytes.fromhex("BF2B00"), log_name)
        except Exception as probe_error:
            if self._is_notification_list_empty_status_word(probe_error):
                debug_print(
                    f"[*] {log_name}: BF2B returned {probe_error}; "
                    "treating as empty pending-notification list (card quirk)."
                )
                return self._empty_notification_metadata_list()
            bf2b_response = self._retrieve_notifications_list_with_session_recovery(
                log_name,
                primary_error,
                probe_error,
            )
        else:
            self._latch_list_notifications_unsupported(primary_error)
        return self._repackage_retrieve_notifications_as_metadata_list(bf2b_response)

    def _latch_list_notifications_unsupported(self, primary_error: Optional[Exception]) -> None:
        # Only a BF2B that answered on the same channel that just refused
        # BF28 proves the card lacks BF28 rather than the session being
        # broken. Latching on anything weaker would turn a recoverable
        # channel fault into a permanent command downgrade.
        if primary_error is None:
            return
        if self._es10b_list_notifications_unsupported:
            return
        self._es10b_list_notifications_unsupported = True
        debug_print(
            "[*] Notification sync: eUICC answers BF2B RetrieveNotificationsList "
            "but refuses BF28 ListNotifications (SGP.32 ES10b function set); "
            "using BF2B for the rest of this session."
        )

    def _retrieve_notifications_list_with_session_recovery(
        self,
        log_name: str,
        primary_error: Optional[Exception],
        probe_error: Exception,
    ) -> bytes:
        # Both notification-list reads were refused on the live channel, so
        # the ES10b session is the suspect rather than the card's function
        # set. This is the one point in a notification read where the
        # logical-channel / STK-mode recovery ladder is warranted.
        debug_print(
            f"[*] {log_name}: BF2B refused as well ({probe_error}); "
            "retrying with logical-channel and STK-mode recovery."
        )
        try:
            return self._send_es10b_store_data(
                bytes.fromhex("BF2B00"),
                log_name,
                allow_stk_retry=True,
            )
        except Exception as bf2b_error:
            if self._is_notification_list_empty_status_word(bf2b_error):
                debug_print(
                    f"[*] {log_name}: BF2B returned {bf2b_error}; "
                    "treating as empty pending-notification list (card quirk)."
                )
                return self._empty_notification_metadata_list()
            primary_text = "DOWNLOAD: ListNotifications skipped (BF28 unsupported)"
            if primary_error is not None:
                primary_text = f"DOWNLOAD: ListNotifications failed ({primary_error})"
            raise RuntimeError(
                f"{primary_text}; BF2B fallback also failed: {bf2b_error}"
            ) from bf2b_error

    def _repackage_retrieve_notifications_as_metadata_list(self, bf2b_response: bytes) -> bytes:
        # SGP.22 §5.7.12 / SGP.32 §5.9.11 RetrieveNotificationsListResponse
        # is a three-way CHOICE:
        #   BF2B LL
        #     A0 LL | 60 LL                  -- notificationList
        #       30 LL | BF37 LL              -- PendingNotification entries
        #         ...
        #         BF2F LL                    -- NotificationMetadata
        #         ...
        #     81 LL                          -- notificationsListResultError
        #     A2 LL                          -- euiccPackageResultList
        #
        # Only notificationList answers the question this read asks; the
        # other two alternatives raise below rather than decode to an
        # empty queue.
        #
        # SGP.22 §5.7.10 ListNotificationsResponse on success:
        #   BF28 LL
        #     A0 LL                          -- notificationMetadataList
        #       BF2F LL  BF2F LL  ...        -- direct metadata entries
        #
        # The repackager walks the BF2B body, harvests each
        # PendingNotification's nested BF2F TLV, and rewraps them inside a
        # BF28 / A0 list so the downstream NotificationMetadataList decoder
        # accepts the buffer.
        #
        # SGP.22 §5.6.4 forbids deleting a notification that was never
        # forwarded, and the caller reads an empty metadata list as ``queue
        # drained`` -- which releases the post-command auto-clear. A body
        # this walker cannot account for therefore raises instead of
        # returning an empty list: an unreadable queue must never be
        # mistaken for an empty one.
        if len(bf2b_response) == 0:
            raise RuntimeError(
                "RetrieveNotificationsList returned no data; the pending-notification "
                "queue could not be read."
            )
        result_error = self._extract_retrieve_notifications_result_error(bf2b_response)
        if isinstance(result_error, int):
            raise RuntimeError(
                "RetrieveNotificationsList returned notificationsListResultError="
                f"{describe_sgp22_notifications_list_result_error(result_error)}; "
                "the pending-notification queue could not be read."
            )
        try:
            root_tag, root_value, _, _ = self._read_tlv(bf2b_response, 0)
        except Exception as parse_error:
            raise RuntimeError(
                f"RetrieveNotificationsList response is not parseable TLV: {parse_error}"
            ) from parse_error
        if root_tag != bytes.fromhex("BF2B"):
            raise RuntimeError(
                "RetrieveNotificationsList response carries root tag "
                f"{root_tag.hex().upper()}; expected BF2B."
            )
        metadata_entries: list[bytes] = []
        notification_list_seen = False
        offset = 0
        while offset < len(root_value):
            try:
                tag_bytes, choice_value, _, next_offset = self._read_tlv(root_value, offset)
            except Exception as parse_error:
                raise RuntimeError(
                    f"RetrieveNotificationsList body is not parseable TLV: {parse_error}"
                ) from parse_error
            if tag_bytes in (b"\xA0", b"\x60"):
                notification_list_seen = True
                inner_offset = 0
                while inner_offset < len(choice_value):
                    try:
                        _, _, pending_raw, inner_next = self._read_tlv(choice_value, inner_offset)
                    except Exception as parse_error:
                        raise RuntimeError(
                            "RetrieveNotificationsList PendingNotification entry is not "
                            f"parseable TLV: {parse_error}"
                        ) from parse_error
                    bf2f_raw = self._find_first_tlv_in_value(pending_raw, bytes.fromhex("BF2F"))
                    if len(bf2f_raw) == 0:
                        raise RuntimeError(
                            "RetrieveNotificationsList PendingNotification carries no BF2F "
                            "NotificationMetadata; the queue entry cannot be identified."
                        )
                    metadata_entries.append(bf2f_raw)
                    inner_offset = inner_next
            offset = next_offset
        if notification_list_seen is False:
            raise RuntimeError(
                "RetrieveNotificationsList response carries no notificationList; "
                "the pending-notification queue could not be read."
            )
        if len(metadata_entries) == 0:
            return self._empty_notification_metadata_list()
        list_value = b"".join(metadata_entries)
        list_tlv = self._wrap_tlv(b"\xA0", list_value)
        return self._wrap_tlv(bytes.fromhex("BF28"), list_tlv)

    def _resolve_eim_poll_entry_indices(
        self,
        entry_index: Optional[Union[int, Sequence[int]]],
    ) -> list[int]:
        eim_configuration_data = self._retrieve_es10b_data(bytes.fromhex("BF5500"), "EIM: InspectEimConfigurationData")
        entries = self._decode_eim_configuration_entries(eim_configuration_data)
        if len(entries) == 0:
            raise RuntimeError("Card did not expose any BF55 eIM configuration entries.")
        # The index range and the per-entry lookup in _build_eim_poll_request
        # have to come from one BF55 read, otherwise an entry the init banner
        # never saw resolves to an out-of-range index.
        self._store_cached_eim_metadata("eim_configuration_data", eim_configuration_data)
        if entry_index is None:
            return list(range(len(entries)))
        return self._select_eim_poll_entry_indices(entry_index, len(entries))

    def _eim_ids_for_entry_indices(self, entry_indices: Sequence[int]) -> dict[int, str]:
        """eimId of each selected entry, from the BF55 read _resolve_eim_poll_entry_indices cached."""
        cache = getattr(self, "_cached_eim_poll_metadata", None)
        blob = cache.get("eim_configuration_data", b"") if isinstance(cache, dict) else b""
        if isinstance(blob, (bytes, bytearray)) is False or len(blob) == 0:
            return {}
        entries = self._decode_eim_configuration_entries(bytes(blob))
        eim_ids: dict[int, str] = {}
        for index in entry_indices:
            if 0 <= index < len(entries):
                eim_id = str(entries[index].get("eim_id", "")).strip()
                if len(eim_id) > 0:
                    eim_ids[index] = eim_id
        return eim_ids

    @staticmethod
    def _select_eim_poll_entry(entries: list, entry_index: int, expected_eim_id: str) -> dict:
        """The BF55 entry a sweep attempt polls: by eimId when the sweep recorded one, else by index."""
        wanted = str(expected_eim_id or "").strip()
        if len(wanted) > 0:
            for candidate in entries:
                if str(candidate.get("eim_id", "")).strip() == wanted:
                    return candidate
            raise EimEntryRemovedError(f"eimId {wanted} is no longer in the card's eIM configuration (BF55)")
        if len(entries) == 0:
            raise RuntimeError("Card did not expose any BF55 eIM configuration entries.")
        if entry_index < 0 or entry_index >= len(entries):
            raise ValueError(f"Requested eIM config_index {entry_index} is out of range (entries={len(entries)}).")
        return entries[entry_index]

    @staticmethod
    def _select_eim_poll_entry_indices(
        entry_index: Union[int, Sequence[int]],
        entry_count: int,
    ) -> list[int]:
        """Narrow a BF55 sweep to one entry or a subset, in the requested order."""
        if isinstance(entry_index, int):
            requested = [entry_index]
        else:
            requested = [int(value) for value in entry_index]
        if len(requested) == 0:
            raise ValueError("Requested eIM entry selection is empty.")
        selected: list[int] = []
        for candidate in requested:
            if candidate < 0 or candidate >= entry_count:
                raise ValueError(f"Requested eIM config_index {candidate} is out of range (entries={entry_count}).")
            if candidate not in selected:
                selected.append(candidate)
        return selected

    def _hex_setting_bytes(
        self,
        value: str,
        label: str,
        allowed_lengths: Optional[set[int]] = None,
        required: bool = True,
    ) -> bytes:
        text = str(value).strip()
        if len(text) == 0:
            if required:
                raise RuntimeError(f"{label} is empty.")
            return b""
        normalized = "".join(ch for ch in text if ch not in " \t\r\n:-")
        if self._is_hex(normalized) is False:
            raise RuntimeError(f"{label} must be valid even-length hex.")
        raw_value = bytes.fromhex(normalized)
        if allowed_lengths is not None and len(raw_value) not in allowed_lengths:
            expected = ", ".join(str(length) for length in sorted(allowed_lengths))
            raise RuntimeError(f"{label} must decode to {expected} byte(s).")
        return raw_value

    def _exchange_apdu(self, apdu: bytes, log_name: str) -> tuple[bytes, int, int]:
        exchange = getattr(self.apdu_channel, "exchange", None)
        if callable(exchange) is False:
            raise RuntimeError("Configured APDU channel does not expose raw exchange support.")
        return exchange(apdu, log_name)

    def _should_include_initial_eim_notify_state_change(self, eim_fqdn: str) -> bool:
        suffixes = tuple(getattr(self.cfg, "EIM_VENDOR_QUIRK_FQDN_SUFFIXES", ()) or ())
        normalized_fqdn = str(eim_fqdn or "").strip().lower().rstrip(".")
        if len(normalized_fqdn) == 0:
            return False
        return any(normalized_fqdn == suffix or normalized_fqdn.endswith("." + suffix) for suffix in suffixes)

    def _get_initial_eim_state_change_cause(self, eim_fqdn: str) -> Optional[int]:
        configured_cause = str(getattr(self.cfg, "EIM_GET_PACKAGE_STATE_CHANGE_CAUSE", "")).strip()
        if len(configured_cause) > 0:
            try:
                value = int(configured_cause, 0)
            except ValueError:
                print("[*] eIM poll: ignoring invalid EIM_GET_PACKAGE_STATE_CHANGE_CAUSE value.")
                return None
            if value < 0 or value > 127:
                print("[*] eIM poll: ignoring out-of-range EIM_GET_PACKAGE_STATE_CHANGE_CAUSE value.")
                return None
            return value
        if self._should_include_initial_eim_notify_state_change(eim_fqdn):
            return 3
        return None

    def _get_eim_package_rplmn_bytes(self) -> bytes:
        configured_rplmn = str(getattr(self.cfg, "EIM_GET_PACKAGE_RPLMN", "")).strip()
        if len(configured_rplmn) == 0:
            return b""
        normalized = "".join(ch for ch in configured_rplmn if ch not in " :-")
        if len(normalized) != 6 or self._is_hex(normalized) is False:
            print(
                "[*] eIM poll: ignoring invalid EIM_GET_PACKAGE_RPLMN value; "
                "expected exactly 3 bytes in hex."
            )
            return b""
        return bytes.fromhex(normalized)

    def cache_eim_poll_metadata(
        self,
        *,
        eid: str = "",
        euicc_configured_data: bytes = b"",
        eim_configuration_data: bytes = b"",
        euicc_info1: bytes = b"",
        euicc_info2: bytes = b"",
    ) -> None:
        self._cached_eim_poll_metadata = {
            "eid": str(eid or "").strip(),
            "euicc_configured_data": bytes(euicc_configured_data or b""),
            "eim_configuration_data": bytes(eim_configuration_data or b""),
            "euicc_info1": bytes(euicc_info1 or b""),
            "euicc_info2": bytes(euicc_info2 or b""),
        }

    def _store_cached_eim_metadata(self, key: str, value: bytes) -> None:
        cache = getattr(self, "_cached_eim_poll_metadata", None)
        if isinstance(cache, dict) is False:
            cache = {}
            self._cached_eim_poll_metadata = cache
        cache[key] = bytes(value or b"")

    def _invalidate_eim_configuration_after_eco(self, package_bytes: bytes) -> None:
        """Drop the cached BF55 blob once an eCO rewrote the card's eIM list.

        _cached_or_retrieve_eim_metadata falls through to a live read on an
        empty value, so an added / deleted / updated eIM reaches the next poll
        without a card round-trip inside the relay and without restarting the
        shell. Dropping it before the response is inspected also covers the
        case where the relay came back empty and the outcome is unknown.
        """
        if package_changes_eim_configuration(package_bytes) is False:
            return
        self._store_cached_eim_metadata("eim_configuration_data", b"")
        print("[*] eCO changed the card's eIM configuration; cached entry list dropped.")

    def _cached_or_retrieve_eim_metadata(self, key: str, payload: bytes, log_name: str) -> bytes:
        cache = getattr(self, "_cached_eim_poll_metadata", {})
        if isinstance(cache, dict):
            value = cache.get(key, b"")
            if isinstance(value, bytes) and len(value) > 0:
                debug_print(f"[*] {log_name}: using init banner cache.")
                return value
        return self._retrieve_es10b_data(payload, log_name)

    def _build_eim_poll_request(
        self,
        matching_id: str,
        entry_index: int,
        expected_eim_id: str = "",
    ) -> EimPollRequest:
        debug_print("\n[*] Phase: Read eIM Metadata")
        euicc_configured_data = self._cached_or_retrieve_eim_metadata(
            "euicc_configured_data",
            bytes.fromhex("BF3C00"),
            "EIM: GetEuiccConfiguredData",
        )
        eim_configuration_data = self._cached_or_retrieve_eim_metadata(
            "eim_configuration_data",
            bytes.fromhex("BF5500"),
            "EIM: GetEimConfigurationData",
        )
        euicc_info1 = self._cached_or_retrieve_eim_metadata(
            "euicc_info1",
            bytes.fromhex("BF2000"),
            "EIM: GetEuiccInfo1",
        )
        euicc_info2 = self._cached_or_retrieve_eim_metadata(
            "euicc_info2",
            bytes.fromhex("BF2200"),
            "EIM: GetEuiccInfo2",
        )
        cache = getattr(self, "_cached_eim_poll_metadata", {})
        eid = str(cache.get("eid", "") if isinstance(cache, dict) else "").strip()
        if len(eid) == 0:
            eid = self._read_card_eid(reselect_isdr=True)
        else:
            debug_print("[*] EIM: GetEID: using init banner cache.")

        entries = self._decode_eim_configuration_entries(eim_configuration_data)
        entry = self._select_eim_poll_entry(entries, entry_index, expected_eim_id)
        eim_id = str(entry.get("eim_id", "")).strip()
        eim_id_type = str(entry.get("eim_id_type", "")).strip()
        eim_fqdn = self._resolve_eim_entry_fqdn(entry, eim_id, eim_id_type)
        self.state.current_euicc_ci_pkid = str(entry.get("euicc_ci_pkid", "")).strip()
        fragments = [f"index={entry_index}", f"fqdn={eim_fqdn}"]
        if len(eim_id) > 0:
            fragments.append(f"eimId={eim_id}")
        if len(eim_id_type) > 0:
            fragments.append(f"eimIdType={eim_id_type}")
        debug_print("[*] Selected eIM entry: " + ", ".join(fragments))

        variant = getattr(self.cfg, "EIM_REQUEST_VARIANT", 0)
        raw_body = None
        notify_state_change = bool(getattr(self.cfg, "EIM_GET_PACKAGE_NOTIFY_STATE_CHANGE", False))
        if notify_state_change is False and self._should_include_initial_eim_notify_state_change(eim_fqdn):
            notify_state_change = True
            print("[*] eIM poll: live endpoint detected; including notifyStateChange in initial GetEimPackage.")
        state_change_cause = self._get_initial_eim_state_change_cause(eim_fqdn)
        if state_change_cause is not None and notify_state_change:
            print(
                "[*] eIM poll: including stateChangeCause in initial GetEimPackage: "
                f"{state_change_cause}"
            )
        # EUICCInfo2 carries no PLMN (its tag 83 is euiccFirmwareVer), so the
        # configured EIM_GET_PACKAGE_RPLMN is the only rPLMN source.
        rplmn_bytes = self._get_eim_package_rplmn_bytes()
        if variant != 2:
            raw_body = self._build_get_eim_package_tlv(
                eid,
                notify_state_change=notify_state_change,
                state_change_cause=state_change_cause,
                rplmn_bytes=rplmn_bytes,
            )
            if len(raw_body) == 0:
                raw_body = None
        if variant == 2:
            raw_body = None
        return EimPollRequest(
            eim_fqdn=eim_fqdn,
            eim_id=eim_id,
            eim_id_type=eim_id_type,
            counter_value=str(entry.get("counter_value", "")).strip(),
            association_token=str(entry.get("association_token", "")).strip(),
            supported_protocol=str(entry.get("supported_protocol", "")).strip(),
            euicc_ci_pkid=str(entry.get("euicc_ci_pkid", "")).strip(),
            indirect_profile_download=str(entry.get("indirect_profile_download", "")).strip(),
            euicc_configured_data=self._b64encode(euicc_configured_data),
            eim_configuration_data=self._b64encode(eim_configuration_data),
            euicc_info1=self._b64encode(euicc_info1),
            euicc_info2=self._b64encode(euicc_info2),
            eid=eid,
            matching_id=matching_id,
            euicc_challenge="",
            trusted_tls_public_key_data=bytes(entry.get("trusted_tls_public_key_data", b"")),
            raw_body=raw_body if raw_body is not None and len(raw_body) > 0 else None,
        )

    @staticmethod
    def _eim_id_type_is_fqdn(eim_id_type: str) -> bool:
        normalized = str(eim_id_type).strip().lower()
        if len(normalized) == 0:
            return False
        return normalized == "2" or normalized.endswith("(2)") or "fqdn" in normalized

    def _resolve_eim_entry_fqdn(self, entry: dict[str, Any], eim_id: str, eim_id_type: str) -> str:
        eim_fqdn = str(entry.get("eim_fqdn", "")).strip()
        if len(eim_fqdn) == 0 and self._eim_id_type_is_fqdn(eim_id_type):
            return str(eim_id).strip()
        return eim_fqdn

    def _retrieve_es10b_data(self, payload: bytes, log_name: str) -> bytes:
        return self._send_es10b_store_data(payload, log_name)

    def _read_card_eid(self, reselect_isdr: bool = True) -> str:
        """Return the card's EID, "" when it gave none; a failure is printed, never raised.

        Once the connect phase has run, the ISD-R is selected behind the IPAd
        declaration and ES10 GetEID is asked there (SGP.22 v3.1 §5.7.20,
        SGP.32 v1.3 §5.9.19), once and with no recovery cascade of its own:
        a refusal starts no reset. GET DATA '5A' on the ECASD, the retrieval of
        SGP.02 v4.2 §2.2.2 that a later eUICC need not answer (a live one
        answered '6D 00'), follows only after a card answer. Without the
        connect phase the read is the ECASD one alone: this method declares
        nothing and selects no ISD-R by itself, so a card session that has
        to stay without the IPAd declaration is not changed by it.
        """
        eid = ""
        isdr_error: Optional[Exception] = None
        if getattr(self, "_phase_connect_complete", False):
            try:
                eid = self._read_eid_from_isdr()
            except Exception as error:
                if isinstance(error, ValueError) is False and self._is_card_status_word_rejection(error) is False:
                    print(f"[*] EIM metadata: failed to read EID ({error}).")
                    return ""
                isdr_error = error
        if len(eid) == 0:
            try:
                eid = self._read_eid_from_ecasd(reselect_isdr)
            except Exception as error:
                if isdr_error is None:
                    print(f"[*] EIM metadata: failed to read EID ({error}).")
                else:
                    print(
                        "[*] EIM metadata: failed to read EID (ES10 GetEID on the ISD-R: "
                        f"{isdr_error}; GET DATA '5A' on the ECASD: {error})."
                    )
                return ""
        if len(eid) == 0:
            if isdr_error is not None:
                print(
                    "[*] EIM metadata: failed to read EID (ES10 GetEID on the ISD-R: "
                    f"{isdr_error}; GET DATA '5A' on the ECASD gave none)."
                )
            return ""
        from SCP11.eim_local.engine.detected import register_detected_eid

        register_detected_eid(eid, "the eSIM Management console")
        return eid

    def _read_eid_from_isdr(self) -> str:
        response = self._send_es10b_store_data(GET_EID_REQUEST, "EIM: GetEID")
        return self._decode_bcd_digits(eid_value(response))

    def _read_eid_from_ecasd(self, reselect_isdr: bool) -> str:
        active_channel = int(self._es10b_logical_channel or 0)
        if active_channel > 0:
            cla_select = cla_for_logical_channel(active_channel, base=0x00)
            cla_cmd = cla_for_logical_channel(active_channel, base=0x80)
        else:
            cla_select = 0x00
            cla_cmd = 0x80
        try:
            ecasd_aid = bytes.fromhex("A0000005591010FFFFFFFF8900000200")
            select_apdu = bytes([cla_select, 0xA4, 0x04, 0x00, len(ecasd_aid)]) + ecasd_aid
            self.apdu_channel.send(select_apdu, "EIM: SELECT ECASD")
            response = self.apdu_channel.send(
                bytes([cla_cmd, 0xCA, 0x00, 0x5A, 0x00]),
                "EIM: GetEID (ECASD)",
            )
        finally:
            if reselect_isdr:
                try:
                    if active_channel > 0:
                        self._select_isd_r_on_channel(active_channel, "EIM: RESELECT ISD-R")
                    else:
                        self._select_isd_r("EIM: RESELECT ISD-R")
                except Exception:
                    pass
        if len(response) == 0:
            return ""
        try:
            tag_bytes, value, _, _ = self._read_tlv(response, 0)
        except ValueError:
            value = response
        else:
            if tag_bytes != b"\x5A":
                return ""
        return self._decode_bcd_digits(value)

    def _decode_eim_configuration_entries(self, response: bytes) -> list:
        entries = []
        for entry in decode_eim_configuration_entries_shared(response):
            if len(str(entry.get("eim_id", "")).strip()) == 0:
                continue
            normalized_entry = dict(entry)
            tls_data = normalized_entry.get("trusted_tls_public_key_data")
            if isinstance(tls_data, bytes):
                normalized_entry["trusted_tls_public_key_data"] = self._extract_direct_tls_subject_public_key_info(tls_data)
            eim_data = normalized_entry.get("eim_public_key_data")
            if isinstance(eim_data, bytes):
                normalized_entry["eim_public_key_data"] = self._extract_direct_tls_subject_public_key_info(eim_data)
            entry = normalized_entry
            if len(entry) == 0:
                continue
            entries.append(entry)
        return entries

    def _find_eim_entry_values(self, data: bytes) -> list:
        matches = []
        seen = set()

        def walk(node_bytes: bytes) -> None:
            """Depth-first walk helper used during the ES10b profile-tree traversal."""
            if len(node_bytes) == 0:
                return

            immediate_tags = []
            offset = 0
            while offset < len(node_bytes):
                try:
                    tag_bytes, value_bytes, _, next_offset = self._read_tlv(node_bytes, offset)
                except Exception:
                    return
                immediate_tags.append(tag_bytes)
                if self._is_constructed_tag(tag_bytes):
                    walk(value_bytes)
                offset = next_offset

            has_identity = b"\x80" in immediate_tags and b"\x81" in immediate_tags
            if has_identity is False:
                return

            fingerprint = node_bytes.hex().upper()
            if fingerprint in seen:
                return
            seen.add(fingerprint)
            matches.append(node_bytes)

        walk(data)
        return matches

    def _decode_eim_configuration_entry(self, value: bytes) -> dict:
        entry = decode_eim_configuration_entry_shared(value)
        tls_data = entry.get("trusted_tls_public_key_data")
        if isinstance(tls_data, bytes):
            entry["trusted_tls_public_key_data"] = self._extract_direct_tls_subject_public_key_info(tls_data)
        eim_data = entry.get("eim_public_key_data")
        if isinstance(eim_data, bytes):
            entry["eim_public_key_data"] = self._extract_direct_tls_subject_public_key_info(eim_data)
        return entry

    def _extract_direct_tls_subject_public_key_info(self, value: bytes) -> bytes:
        if len(value) == 0:
            return b""
        try:
            tag_bytes, inner_value, _, _ = self._read_tlv(value, 0)
        except Exception:
            return b""
        if tag_bytes == b"\xA1":
            # BF55 A1 carries a certificate object, not a direct HTTPS SPKI pin.
            return b""
        return self._extract_subject_public_key_info(value)

    def _extract_subject_public_key_info(self, value: bytes) -> bytes:
        if len(value) == 0:
            return b""

        try:
            tag_bytes, inner_value, raw_tlv, _ = self._read_tlv(value, 0)
        except Exception:
            return b""
        if tag_bytes == b"\x30":
            certificate_spki = self._extract_certificate_subject_public_key_info(raw_tlv)
            if len(certificate_spki) > 0:
                return certificate_spki
            return raw_tlv

        if self._is_constructed_tag(tag_bytes):
            try:
                first_tag, _, _, next_offset = self._read_tlv(inner_value, 0)
            except Exception:
                return b""
            if first_tag == b"\x30" and next_offset < len(inner_value):
                remainder = inner_value[next_offset:]
                if len(remainder) > 0 and remainder[0] == 0x03:
                    spki = self._wrap_tlv(b"\x30", inner_value)
                    certificate_spki = self._extract_certificate_subject_public_key_info(spki)
                    if len(certificate_spki) > 0:
                        return certificate_spki
                    return spki

            nested_spki = self._extract_subject_public_key_info(inner_value)
            if len(nested_spki) > 0:
                return nested_spki
        return b""

    def _extract_certificate_subject_public_key_info(self, value: bytes) -> bytes:
        try:
            certificate = crypto_x509.load_der_x509_certificate(value)
        except Exception:
            return b""
        return certificate.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def note_state_change(self, cause: int) -> None:
        """Have the next GetEimPackage report a Profile state change the eIM did not order.

        notifyStateChange tells the eIM to update what it knows of the eUICC, and
        stateChangeCause is mandatory beside it (SGP.32 v1.2 §6.3.2.6, Table 16). SGP.32 v1.3
        §3.2.3.1 step 17 and §3.2.3.2 step 24 have the IPA send it after an immediate Profile
        enabling; the same holds for a Fallback the IPA ran (cause fallback).
        """
        from SCP11.eim_local.engine.codec import STATE_CHANGE_CAUSES

        if cause not in STATE_CHANGE_CAUSES:
            raise ValueError(f"stateChangeCause {cause} is not a StateChangeCause value (SGP.32 v1.2 §6.3.2.6).")
        self._state_change_serial = int(getattr(self, "_state_change_serial", 0)) + 1
        self._pending_state_change = (self._state_change_serial, int(cause))

    def _get_eim_package_reporting_state_change(self, request: EimPollRequest):
        """GetEimPackage, carrying notifyStateChange while a state change is pending.

        The pending change is cleared once a GetEimPackage that carried it was answered, unless
        another change was noted in the meantime. Only the ASN.1 body is rewritten; a request
        without one (EIM_REQUEST_VARIANT 2) goes out as it is.
        """
        pending = getattr(self, "_pending_state_change", None)
        if pending is None or request.raw_body is None:
            return self._get_eim_package(request)
        from SCP11.eim_local.engine.codec import STATE_CHANGE_CAUSES

        _serial, cause = pending
        body = self._build_get_eim_package_tlv(
            request.eid,
            notify_state_change=True,
            state_change_cause=cause,
            rplmn_bytes=self._get_eim_package_rplmn_bytes(),
        )
        if len(body) == 0:
            return self._get_eim_package(request)
        reporting = copy.deepcopy(request)
        reporting.raw_body = body
        print(
            "[*] eIM poll: GetEimPackage with notifyStateChange, "
            f"stateChangeCause {STATE_CHANGE_CAUSES[cause]}({cause})."
        )
        response = self._get_eim_package(reporting)
        if getattr(self, "_pending_state_change", None) == pending:
            self._pending_state_change = None
        return response

    def _get_eim_package(self, request: EimPollRequest):
        debug_print("\n[*] Phase: GetEimPackage")
        if self.profile_provider is None:
            raise RuntimeError("No profile provider configured for eIM package exchange.")
        request = self._sanitize_eim_poll_request(request)
        try:
            response = self.profile_provider.get_eim_package(request)
        except NotImplementedError as error:
            raise RuntimeError(f"Provider getEimPackage is not implemented: {error}") from error
        except Exception as error:
            variant_response = self._probe_get_eim_package_variants_after_error(
                request,
                error,
                tried_bodies=[request.raw_body] if request.raw_body is not None else None,
            )
            if variant_response is not None:
                debug_print(
                    f"[+] eIM package response: packages={len(variant_response.euicc_package_list)}, "
                    f"complete={variant_response.polling_complete}, "
                    f"retryAfter={variant_response.retry_after_seconds}"
                )
                return variant_response
            raise RuntimeError(f"Provider getEimPackage failed: {error}") from error
        response = self._probe_get_eim_package_variants(request, response)
        debug_print(
            f"[+] eIM package response: packages={len(response.euicc_package_list)}, "
            f"complete={response.polling_complete}, retryAfter={response.retry_after_seconds}"
        )
        return response

    def _provide_eim_package_result(self, request: EimPollRequest) -> dict:
        debug_print("\n[*] Phase: ProvideEimPackageResult")
        if self.profile_provider is None:
            raise RuntimeError("No profile provider configured for eIM package exchange.")
        request = self._sanitize_eim_poll_request(request)
        try:
            response = self.profile_provider.provide_eim_package_result(request)
        except NotImplementedError as error:
            raise RuntimeError(f"Provider provideEimPackageResult is not implemented: {error}") from error
        except Exception as error:
            raise RuntimeError(f"Provider provideEimPackageResult failed: {error}") from error
        self._remove_acknowledged_results(response)
        return response

    def _handle_notification_esipa(self, request: EimPollRequest) -> None:
        """ESipa.HandleNotification to the eIM (SGP.32 v1.3 §5.14.7); ``raw_body`` is the BF3D request."""
        debug_print("\n[*] Phase: ESipa HandleNotification")
        if self.profile_provider is None:
            raise RuntimeError("No profile provider configured for eIM package exchange.")
        request = self._sanitize_eim_poll_request(request)
        try:
            self.profile_provider.handle_notification_esipa(request)
        except NotImplementedError as error:
            raise RuntimeError(f"Provider ESipa handleNotification is not implemented: {error}") from error
        except Exception as error:
            raise RuntimeError(f"Provider ESipa handleNotification failed: {error}") from error

    def _remove_acknowledged_results(self, response: Any) -> None:
        """Delete what the eIM acknowledged from the eUICC (SGP.32 v1.3 §3.3.1 steps 13 and 15).

        The eIM answers ProvideEimPackageResult with the sequence numbers of
        the signed eUICC Package Results and Notifications it processed; the
        IPA removes each with ES10b.RemoveNotificationFromList. Until then a
        delivered result stays on the card (§2.11.2.1).
        """
        encoded = self._find_eim_acknowledgements(response)
        if encoded is None:
            return
        try:
            if isinstance(encoded, (bytes, bytearray)):
                raw = bytes(encoded)
            else:
                raw = base64.b64decode(str(encoded).strip(), validate=True)
            sequence_numbers = decode_eim_acknowledgements(raw)
        except ValueError as error:
            print(f"[*] eIM acknowledgements could not be decoded ({error}); nothing removed from the eUICC.")
            return
        if len(sequence_numbers) == 0:
            return
        print(
            "[*] eIM acknowledged seqNumber "
            + ", ".join(str(sequence_number) for sequence_number in sequence_numbers)
            + "; removing from the eUICC."
        )
        for sequence_number in sequence_numbers:
            self._remove_notification_from_list(sequence_number)

    @staticmethod
    def _find_eim_acknowledgements(response: Any) -> Any:
        """Return the base64 (or raw) EimAcknowledgements a provider answer carries, else None."""
        if isinstance(response, dict) is False:
            return None
        pending = [response]
        while len(pending) > 0:
            node = pending.pop(0)
            value = node.get("eimAcknowledgements")
            if isinstance(value, (str, bytes, bytearray)) and len(value) > 0:
                return value
            for key in ("body", "data", "provideEimPackageResultResponse", "provideEimPackageResultOk"):
                nested = node.get(key)
                if isinstance(nested, dict):
                    pending.append(nested)
        return None

    def _poll_eim(self, request: EimPollRequest):
        return self._get_eim_package(request)

    def _sanitize_eim_poll_request(self, request: EimPollRequest) -> EimPollRequest:
        if str(getattr(request, "euicc_challenge", "") or "") == "":
            return request
        sanitized = copy.deepcopy(request)
        sanitized.euicc_challenge = ""
        return sanitized

    def _coerce_eim_poll_response(self, response: Any) -> EimPollResponse:
        if isinstance(response, EimPollResponse):
            return response
        if hasattr(response, "euicc_package_list") and hasattr(response, "polling_complete"):
            return EimPollResponse(
                transaction_id=str(getattr(response, "transaction_id", "") or ""),
                euicc_package_list=list(getattr(response, "euicc_package_list", []) or []),
                package_format=str(getattr(response, "package_format", "") or ""),
                polling_complete=bool(getattr(response, "polling_complete", True)),
                retry_after_seconds=int(getattr(response, "retry_after_seconds", 0) or 0),
                eim_result_code=getattr(response, "eim_result_code", None),
            )
        if isinstance(response, dict) is False:
            return EimPollResponse()

        candidates = []

        def collect(node: Any) -> None:
            """Collect and aggregate results from parallel sub-operations."""
            if isinstance(node, dict) is False:
                return
            candidates.append(node)
            for key in (
                "body",
                "data",
                "getEimPackageResponse",
                "getEimPackageOk",
                "provideEimPackageResultResponse",
                "provideEimPackageResultOk",
            ):
                nested = node.get(key)
                if isinstance(nested, dict):
                    collect(nested)

        def to_response(node: dict) -> EimPollResponse:
            """Serialise the orchestrator result to a JSON-serialisable response dict."""
            package_list = []
            for key in ("euiccPackageList", "packages", "packageList", "requestPackageJson"):
                value = node.get(key)
                if isinstance(value, list):
                    package_list = [str(item) for item in value if isinstance(item, (str, bytes))]
                    break
            if len(package_list) == 0:
                for key in ("euiccPackage", "packageData", "euiccPackageRequest", "requestPackageJson"):
                    value = node.get(key)
                    if isinstance(value, str) and len(value) > 0:
                        package_list = [value]
                        break
            retry_after = node.get("retryAfterSeconds", node.get("retryCounter", 0))
            try:
                retry_after_int = int(retry_after)
            except Exception:
                retry_after_int = 0
            result_code = node.get("eimResultCode", node.get("eimPackageError"))
            if isinstance(result_code, bool):
                result_code = int(result_code)
            elif isinstance(result_code, (int, float)) is False:
                result_code = None
            return EimPollResponse(
                transaction_id=str(
                    node.get("transactionId", node.get("transactionID", node.get("eimTransactionId", ""))) or ""
                ),
                euicc_package_list=package_list,
                package_format=str(node.get("packageFormat", node.get("euiccPackageFormat", "")) or ""),
                polling_complete=bool(node.get("pollingComplete", True)),
                retry_after_seconds=retry_after_int,
                eim_result_code=result_code,
            )

        def score(value: EimPollResponse) -> tuple[int, int, int, int]:
            """Compute a fitness score for this orchestrator attempt used by the retry ladder."""
            return (
                1 if len(value.euicc_package_list) > 0 else 0,
                1 if value.polling_complete is False else 0,
                1 if value.eim_result_code is not None else 0,
                1 if len(value.transaction_id) > 0 else 0,
            )

        collect(response)
        if len(candidates) == 0:
            return EimPollResponse()
        best = EimPollResponse()
        best_score = (-1, -1, -1, -1)
        for candidate in candidates:
            normalized = to_response(candidate)
            current_score = score(normalized)
            if current_score > best_score:
                best = normalized
                best_score = current_score
        return best

    def _has_eim_poll_follow_up(self, response: EimPollResponse) -> bool:
        if len(response.euicc_package_list) > 0:
            return True
        if response.polling_complete is False:
            return True
        if response.eim_result_code is not None:
            return True
        return False

    def _should_continue_polling_after_provide_eim_acknowledgement(
        self,
        response: EimPollResponse,
    ) -> bool:
        if self._has_eim_poll_follow_up(response):
            return False
        package_format = str(getattr(response, "package_format", "") or "").strip()
        if package_format in {"eimAcknowledgements", "emptyResponse"}:
            return True
        return False

    def _build_eim_timeout_retry_request(
        self,
        request: EimPollRequest,
        error: Exception,
    ) -> Optional[EimPollRequest]:
        error_text = str(error).lower()
        if "timed out" not in error_text:
            return None
        if request.raw_body is None or len(request.raw_body) == 0:
            return None
        if request.raw_body.startswith(bytes.fromhex("BF4F")) is False:
            return None
        variant_requests = self._build_get_eim_package_variant_requests(request)
        if len(variant_requests) == 0:
            return None
        _, retry_request = variant_requests[0]
        return retry_request

    def _probe_get_eim_package_variants(
        self,
        request: EimPollRequest,
        initial_response: EimPollResponse,
    ) -> EimPollResponse:
        if self._should_probe_get_eim_package_variants(request, initial_response) is False:
            return initial_response
        if self.profile_provider is None:
            return initial_response
        variant_requests = self._build_get_eim_package_variant_requests(request)
        if len(variant_requests) == 0:
            return initial_response
        best_response = initial_response
        print("[*] eIM poll variant probe: initial response returned undefinedError(127); trying alternative GetEimPackage variants.")
        for variant_name, variant_request in variant_requests:
            print(f"[*] eIM poll variant probe: trying {variant_name}.")
            try:
                response = self.profile_provider.get_eim_package(variant_request)
            except Exception as error:
                print(f"[*] eIM poll variant probe: {variant_name} failed ({error}).")
                continue
            result_code = response.eim_result_code
            print(
                f"[*] eIM poll variant probe: {variant_name} -> packages={len(response.euicc_package_list)} "
                f"complete={response.polling_complete} result={result_code}"
            )
            best_response = self._select_better_get_eim_package_response(best_response, response)
            if self._is_acceptable_get_eim_package_response(response):
                print(f"[+] eIM poll variant probe: selected {variant_name}.")
                return response
        print("[*] eIM poll variant probe: no variant improved on undefinedError(127).")
        return best_response

    def _probe_get_eim_package_variants_after_error(
        self,
        request: EimPollRequest,
        initial_error: Exception,
        tried_bodies: Optional[list[bytes]] = None,
    ) -> Optional[EimPollResponse]:
        if self.profile_provider is None:
            return None
        if self._should_probe_get_eim_package_variants_after_error(request, initial_error) is False:
            return None
        variant_requests = self._build_get_eim_package_variant_requests(
            request,
            additional_seen_bodies=tried_bodies,
        )
        if len(variant_requests) == 0:
            return None
        best_response = None
        print(
            "[*] eIM poll variant probe: initial request failed; trying alternative "
            "GetEimPackage variants."
        )
        for variant_name, variant_request in variant_requests:
            print(f"[*] eIM poll variant probe: trying {variant_name}.")
            try:
                response = self.profile_provider.get_eim_package(variant_request)
            except Exception as error:
                print(f"[*] eIM poll variant probe: {variant_name} failed ({error}).")
                continue
            result_code = response.eim_result_code
            print(
                f"[*] eIM poll variant probe: {variant_name} -> packages={len(response.euicc_package_list)} "
                f"complete={response.polling_complete} result={result_code}"
            )
            best_response = self._select_better_get_eim_package_response(best_response, response)
            if self._is_acceptable_get_eim_package_response(response):
                print(f"[+] eIM poll variant probe: selected {variant_name}.")
                return response
        if best_response is not None:
            if (
                len(best_response.euicc_package_list) == 0
                and best_response.eim_result_code is None
            ):
                print("[*] eIM poll variant probe: no variant produced a meaningful response after the initial failure.")
                return None
            best_code = best_response.eim_result_code
            print(
                "[*] eIM poll variant probe: no variant produced a usable response after the initial failure; "
                f"returning best observed result={best_code} packages={len(best_response.euicc_package_list)}."
            )
            return best_response
        print("[*] eIM poll variant probe: no variant produced a usable response after the initial failure.")
        return None

    def _should_probe_get_eim_package_variants(
        self,
        request: EimPollRequest,
        response: EimPollResponse,
    ) -> bool:
        if request.raw_body is None or len(request.raw_body) == 0:
            return False
        if request.raw_body.startswith(bytes.fromhex("BF4F")) is False:
            return False
        if len(response.euicc_package_list) > 0:
            return False
        if response.eim_result_code != 127:
            return False
        return True

    def _should_probe_get_eim_package_variants_after_error(
        self,
        request: EimPollRequest,
        error: Exception,
    ) -> bool:
        if request.raw_body is None or len(request.raw_body) == 0:
            return False
        if request.raw_body.startswith(bytes.fromhex("BF4F")) is False:
            return False
        error_text = str(error).lower()
        if "timed out" in error_text:
            return True
        return False

    def _is_acceptable_get_eim_package_response(self, response: EimPollResponse) -> bool:
        if len(response.euicc_package_list) > 0:
            return True
        if response.eim_result_code is None:
            return False
        if response.eim_result_code != 127:
            return True
        return False

    def _score_get_eim_package_response(self, response: Optional[EimPollResponse]) -> tuple[int, int, int]:
        if response is None:
            return (-2, -1, -1)
        package_count = len(response.euicc_package_list)
        if package_count > 0:
            return (3, package_count, 0)
        if response.eim_result_code is None:
            return (-1, 0, 0)
        if response.eim_result_code != 127:
            return (1, 0, -int(response.eim_result_code))
        return (0, 0, 0)

    def _select_better_get_eim_package_response(
        self,
        current_best: Optional[EimPollResponse],
        candidate: Optional[EimPollResponse],
    ) -> Optional[EimPollResponse]:
        if self._score_get_eim_package_response(candidate) > self._score_get_eim_package_response(current_best):
            return candidate
        return current_best

    def _build_get_eim_package_variant_requests(
        self,
        request: EimPollRequest,
        additional_seen_bodies: Optional[list[bytes]] = None,
    ) -> list[tuple[str, EimPollRequest]]:
        seen_bodies = set()
        if request.raw_body is not None and len(request.raw_body) > 0:
            seen_bodies.add(request.raw_body)
        if isinstance(additional_seen_bodies, list):
            for body in additional_seen_bodies:
                if isinstance(body, bytes) and len(body) > 0:
                    seen_bodies.add(body)
        variants = []
        state_change_cause = self._get_initial_eim_state_change_cause(request.eim_fqdn)
        candidate_rplmn_values = []
        configured_rplmn = self._get_eim_package_rplmn_bytes()
        if len(configured_rplmn) > 0:
            candidate_rplmn_values.append(configured_rplmn)
        candidate_definitions = [
            ("eid-only", False, None, b""),
            ("notify-state-change", True, None, b""),
        ]
        if state_change_cause is not None:
            candidate_definitions.append(
                ("notify-state-change-cause", True, state_change_cause, b"")
            )
        for candidate_rplmn in candidate_rplmn_values:
            candidate_definitions.append(
                ("notify-state-change-rplmn", True, None, candidate_rplmn)
            )
            if state_change_cause is not None:
                candidate_definitions.append(
                    (
                        "notify-state-change-cause-rplmn",
                        True,
                        state_change_cause,
                        candidate_rplmn,
                    )
                )
        for variant_name, use_notify, effective_state_change_cause, rplmn_bytes in candidate_definitions:
            raw_body = self._build_get_eim_package_tlv(
                request.eid,
                notify_state_change=use_notify,
                state_change_cause=effective_state_change_cause,
                rplmn_bytes=rplmn_bytes,
            )
            if len(raw_body) == 0:
                continue
            if raw_body in seen_bodies:
                continue
            seen_bodies.add(raw_body)
            variant_request = copy.deepcopy(request)
            variant_request.euicc_challenge = ""
            variant_request.raw_body = raw_body
            variants.append((variant_name, variant_request))
        return variants

    def _as_https_smdp(self, smdp_address: str) -> str:
        cleaned = smdp_address.strip()
        if len(cleaned) == 0:
            return ""
        lowered = cleaned.lower()
        if lowered.startswith("http://") or lowered.startswith("https://"):
            return cleaned.rstrip("/")
        return f"https://{cleaned.rstrip('/')}"

    def _profile_download_provider_base_url(self, smdp_address: str) -> str:
        provider_override = str(
            getattr(self, "_profile_download_base_url_override", "") or ""
        ).strip()
        if len(provider_override) > 0:
            return provider_override.rstrip("/")
        try:
            from SCP11.live.es9_client import local_eim_service_route
        except ImportError:
            local = ""
        else:
            local = local_eim_service_route(smdp_address)
        if len(local) > 0:
            print(f"[*] RSP Server {smdp_address}: answered by the running Local eIM service at {local}.")
            return local
        return self._as_https_smdp(smdp_address)

    def _relay_eim_package_to_card(
        self,
        package_bytes: bytes,
        poll_round: int,
        package_index: int,
        source: str = "",
    ) -> bytes:
        """Run one eIM Package on the card; *source* names where it came from when no poll fetched it."""
        self._no_eim_package_result_owed = ""
        log_name = f"EIM: RelayPackage [poll={poll_round} package={package_index}]"
        attempt_context = getattr(self, "_current_eim_poll_attempt_context", None)
        attempt_label = ""
        if isinstance(attempt_context, dict):
            attempt_label = str(attempt_context.get("label", "") or "").strip()
        if len(source) > 0:
            log_name = f"EIM: InjectedPackage [package={package_index}]"
            source_text = source
        elif len(attempt_label) > 0:
            source_text = f"from eIM poll {attempt_label} poll_round={poll_round}"
        else:
            source_text = f"from poll round {poll_round}"
        print(
            f"[*] Relaying eIM package {package_index} {source_text}: "
            f"tag={self._tag_hex(package_bytes)} len={len(package_bytes)}"
        )
        print_hex_payload("Full eIM package", package_bytes)
        print_tlv_decode("Full eIM package", package_bytes)
        print_eim_package_wrapper_summary(package_bytes)
        parsed = parse_eim_package(package_bytes)
        print(f"[*] eIM package type: {parsed.package_type}")

        if len(self._unrecognised_eim_package_tag(package_bytes)) > 0:
            return self._forward_unrecognised_eim_package(package_bytes, log_name)
        if (
            parsed.package_type == TYPE_INDIRECT_PROFILE_DOWNLOAD
            and parsed.smdp_address is not None
            and parsed.matching_id is not None
        ):
            print(
                f"[*] Indirect profile download: smdp={parsed.smdp_address} matchingId={parsed.matching_id!r}; "
                "running SGP.22 profile download."
            )
            return self._run_triggered_profile_download(parsed, parsed.smdp_address, parsed.matching_id)
        if parsed.package_type == TYPE_PROFILE_DOWNLOAD_TRIGGER:
            return self._handle_profile_download_trigger(parsed)
        if parsed.package_type == TYPE_EUICC_CONFIGURATION:
            last_response = self._build_package_data_response(parsed, log_name)
            self.state.eim_package_response = last_response
            self._print_eim_card_response(last_response)
            self._sync_pending_notifications(last_response)
            return last_response

        if len(parsed.card_request) > 0:
            print(
                f"[*] eIM inner card request: tag={self._tag_hex(parsed.card_request)} "
                f"len={len(parsed.card_request)}"
            )
        preserve_signed_wrapper_types = (
            TYPE_PROFILE_STATE_MANAGEMENT,
            TYPE_EIM_CONFIGURATION_OBJECT,
            TYPE_EUICC_CONFIGURATION,
            TYPE_PROFILE_DOWNLOAD_TRIGGER,
        )
        if parsed.package_type in preserve_signed_wrapper_types:
            print("[*] eIM package will be relayed with its signed wrapper intact.")
        if parsed.package_type in (TYPE_PROFILE_STATE_MANAGEMENT, TYPE_EIM_CONFIGURATION_OBJECT):
            if len(package_bytes) <= 0xFF:
                last_response = self._retrieve_es10b_data(package_bytes, log_name)
            else:
                last_response = self._send_personalization_store_data(package_bytes, log_name)
            self.state.eim_package_response = last_response
            if parsed.package_type == TYPE_EIM_CONFIGURATION_OBJECT:
                self._invalidate_eim_configuration_after_eco(package_bytes)
            if len(last_response) == 0:
                print("[*] eIM relay completed with empty card response.")
                self._sync_pending_notifications()
                return last_response
            self._print_eim_card_response(last_response)
            if parsed.package_type == TYPE_PROFILE_STATE_MANAGEMENT:
                last_response = self._build_profile_state_management_result(
                    last_response, log_name, package_bytes
                )
            self._sync_pending_notifications(last_response)
            return last_response
        if len(parsed.card_request) > 0 and parsed.package_type not in preserve_signed_wrapper_types:
            last_response = self._retrieve_es10b_data(parsed.card_request, log_name)
            self.state.eim_package_response = last_response
            if len(last_response) == 0:
                print("[*] eIM relay completed with empty card response.")
                self._sync_pending_notifications()
                return last_response
            self._print_eim_card_response(last_response)
            self._sync_pending_notifications(last_response)
            return last_response

        segments = self._segment_card_package(package_bytes)
        print(f"[*] eIM package segmented into {len(segments)} ES10b payload(s).")
        last_response = b""
        for segment_index, segment in enumerate(segments, start=1):
            last_response = self._send_personalization_store_data(
                segment,
                f"{log_name} [{segment_index}/{len(segments)}]",
            )
        self.state.eim_package_response = last_response
        if len(last_response) == 0:
            print("[*] eIM relay completed with empty card response.")
            self._sync_pending_notifications()
            return last_response
        self._print_eim_card_response(last_response)
        self._handle_profile_load_result(last_response)
        self._sync_pending_notifications(last_response)
        return last_response

    def _print_eim_card_response(self, response: bytes) -> None:
        print_hex_payload("eIM card response", response)
        print_tlv_decode("eIM card response", response)

    def _unrecognised_eim_package_tag(self, package_bytes: bytes) -> bytes:
        """Root tag of a well-formed eIM package no SGP.32 handler here claims, else b""."""
        parsed = parse_eim_package(package_bytes)
        if parsed.package_type != TYPE_GENERIC:
            return b""
        return parsed.root_tag

    def _forward_unrecognised_eim_package(self, package_bytes: bytes, log_name: str) -> bytes:
        """Hand an eIM package the IPA cannot interpret to the eUICC, once.

        The card receives it as ES10b STORE DATA on the ISD-R channel, and
        ProvideEimPackageResult passes its answer on when it carries the
        package's own tag. A status word or an empty answer becomes
        eimPackageResultResponseError unknownPackage(2) (SGP.32 v1.3 §6.3.2.7),
        on which the eIM manages its pending packages (§5.14.6); a package left
        without any result stays pending ahead of the rest of the queue.
        """
        print(
            f"[*] eIM package tag={self._tag_hex(package_bytes)} is not an SGP.32 "
            "GetEimPackageResponse alternative; forwarding it to the eUICC."
        )
        try:
            if len(package_bytes) <= 0xFF:
                card_response = self._retrieve_es10b_data(package_bytes, log_name)
            else:
                card_response = self._send_personalization_store_data(package_bytes, log_name)
        except Exception as error:
            # Only the card's own refusal is an answer; a failed link
            # leaves the package unanswered for the next poll.
            if self._is_card_status_word_rejection(error) is False:
                raise
            print(
                f"[*] eUICC declined the package ({error}); answering the eIM "
                "with unknownPackage(2)."
            )
            return self._build_eim_package_result_response_error(2)
        self.state.eim_package_response = card_response
        if len(card_response) == 0:
            print("[*] eUICC returned no data for the package; answering the eIM with unknownPackage(2).")
            return self._build_eim_package_result_response_error(2)
        self._print_eim_card_response(card_response)
        return card_response

    def _answers_unrecognised_eim_package(self, card_response: bytes, package_bytes: bytes) -> bool:
        # The request/result pairs SGP.32 v1.3 §6.3.2.6 / §6.3.2.7 define
        # share their tag ('BF51', 'BF52', 'BF54'); an answer to a package
        # outside them is accepted on the same terms, next to the
        # eimPackageResultResponseError [0] the relay builds itself.
        package_tag = self._unrecognised_eim_package_tag(package_bytes)
        if len(package_tag) == 0:
            return False
        try:
            answer_tag, _, answer_raw, _ = self._read_tlv(card_response, 0)
        except ValueError:
            return False
        if len(answer_raw) != len(card_response):
            return False
        return answer_tag in (package_tag, b"\xA0")

    def _build_profile_state_management_result(self, card_response: bytes, log_name: str, package_bytes: bytes = b"") -> bytes:
        """Return the card-produced SGP.32 EuiccPackageResult payload."""
        print(f"[*] eIM ProfileStateManagementResult ({len(card_response)} bytes): {card_response.hex().upper()}")
        return card_response

    def _extract_request_metadata_sequence(self, package_bytes: bytes) -> bytes:
        """Extract only the metadata fields (80, 5A, 81, 82) from inside
        the BF51 request's SEQUENCE. The SEQUENCE may also contain the
        card request (A7) -- we strip that so it is not echoed back in
        the response.
        """
        if len(package_bytes) == 0:
            return b""
        try:
            root_tag, root_value, _, _ = self._read_tlv(package_bytes, 0)
        except Exception:
            return b""
        if root_tag != bytes.fromhex("BF51"):
            return b""
        try:
            seq_tag, seq_value, _, _ = self._read_tlv(root_value, 0)
        except Exception:
            return b""
        if seq_tag != bytes.fromhex("30"):
            return b""
        # Rebuild the SEQUENCE with only the correlation metadata fields.
        rebuilt = b""
        offset = 0
        while offset < len(seq_value):
            try:
                tag_bytes, field_value, field_raw, next_offset = self._read_tlv(seq_value, offset)
            except Exception:
                break
            if tag_bytes in (b"\x80", b"\x5A", b"\x81", b"\x82"):
                rebuilt += field_raw
            offset = next_offset
        if len(rebuilt) == 0:
            return b""
        return self._wrap_tlv(bytes.fromhex("30"), rebuilt)

    def _build_get_certs_request_payload(self, euicc_ci_pkid: bytes = b"") -> bytes:
        """Build GetCertsRequest (BF56); euiccCiPKId takes automatic tag [0] (SGP.32 v1.3)."""
        pkid = bytes(euicc_ci_pkid or b"")
        if len(pkid) == 0:
            return bytes.fromhex("BF5600")
        return self._wrap_tlv(bytes.fromhex("BF56"), self._wrap_tlv(b"\x80", pkid))

    def _handle_profile_download_trigger(self, parsed: Any) -> bytes:
        """Act on a ProfileDownloadTriggerRequest (SGP.32 v1.3 section 2.11.1.3).

        activationCode and contactDefaultSmdp start the SGP.22 download against
        the named or the eUICC's default SM-DP+, directly, or through the eIM
        when YGGDRASIM_IPA_INDIRECT_DOWNLOAD asks for it (an IPA supporting both
        may choose, section 2.11.1.3). A trigger without profileDownloadData runs
        the indirect download (section 3.2.3.2), which section 2.11.1.3 allows
        for an IPA declaring eimDownloadDataHandling. A trigger the IPA cannot
        use is answered with invalidPackageFormat (section 3.2.3.1 steps 3 and
        4): an Activation Code that is not SGP.22 section 4.1, contactDefaultSmdp
        with no default SM-DP+ address, contactSmds with no SM-DS address in
        the trigger or on the eUICC, or no profileDownloadData from an IPA that
        does not declare eimDownloadDataHandling. contactSmds starts an Event
        Retrieval (section 3.9.2) and the downloads its Event Records lead to.
        """
        choice = str(getattr(parsed, "download_data_choice", "") or "")
        if choice == DOWNLOAD_DATA_ACTIVATION_CODE:
            if parsed.smdp_address is None or parsed.matching_id is None:
                return self._reject_malformed_profile_download_trigger(
                    parsed, "activation code is not a valid SGP.22 section 4.1 code"
                )
            if _indirect_download_preferred() and self._ipa_declares_feature(IPA_FEATURE_INDIRECT):
                return self._run_indirect_profile_download(
                    parsed, smdp_address=parsed.smdp_address, matching_id=parsed.matching_id
                )
            print(
                f"[*] Profile download trigger: smdp={parsed.smdp_address} "
                f"matchingId={parsed.matching_id!r}; running SGP.22 profile download."
            )
            return self._run_triggered_profile_download(parsed, parsed.smdp_address, parsed.matching_id)
        if choice == DOWNLOAD_DATA_CONTACT_DEFAULT_SMDP:
            default_smdp = self._read_default_smdp_address()
            if len(default_smdp) == 0:
                return self._reject_malformed_profile_download_trigger(
                    parsed, "contactDefaultSmdp requested but the eUICC has no default SM-DP+ address"
                )
            if _indirect_download_preferred() and self._ipa_declares_feature(IPA_FEATURE_INDIRECT):
                return self._run_indirect_profile_download(parsed, smdp_address=default_smdp, matching_id="")
            print(
                f"[*] Profile download trigger: contactDefaultSmdp -> {default_smdp}; "
                "running SGP.22 profile download."
            )
            return self._run_triggered_profile_download(parsed, default_smdp, "")
        if choice == DOWNLOAD_DATA_CONTACT_SMDS:
            return self._run_event_retrieval_trigger(parsed)
        if self._ipa_declares_feature(IPA_FEATURE_EIM_DOWNLOAD_DATA_HANDLING):
            return self._run_indirect_profile_download(parsed)
        return self._reject_malformed_profile_download_trigger(
            parsed, "trigger carries no profileDownloadData and this IPA does not declare eimDownloadDataHandling"
        )

    def _reject_malformed_profile_download_trigger(self, parsed: Any, reason: str) -> bytes:
        print(
            f"[!] Profile download trigger rejected: {reason}; "
            "returning eimPackageResultResponseError invalidPackageFormat(1) to eIM."
        )
        eim_response = self._build_eim_package_result_response_error(
            1,
            bytes(getattr(parsed, "eim_transaction_id", b"") or b""),
        )
        self.state.eim_package_response = eim_response
        return eim_response

    def _refuse_profile_download_trigger(self, parsed: Any, reason: str) -> bytes:
        print(
            f"[!] Profile download trigger refused: {reason}; "
            "returning ProfileDownloadTriggerResult undefinedError(127) to eIM."
        )
        eim_response = self._build_profile_download_trigger_result_error(
            eim_transaction_id=bytes(getattr(parsed, "eim_transaction_id", b"") or b""),
            error_reason=127,
        )
        self.state.eim_package_response = eim_response
        return eim_response

    def _read_default_smdp_address(self) -> str:
        """Return defaultDpAddress from ES10a.GetEuiccConfiguredData (BF3C, tag 80)."""
        return self._read_configured_address(b"\x80")

    def _read_root_smds_address(self) -> str:
        """Return rootDsAddress from ES10a.GetEuiccConfiguredData (BF3C, tag 81).

        SGP.22 v3.1 §5.7.3: a zero-length rootDsAddress means no Root SM-DS is
        configured. additionalRootDsAddresses, the further ones a version 3
        eUICC may list, are not read: a contactSmds trigger without an address
        goes to the first Root SM-DS.
        """
        return self._read_configured_address(b"\x81")

    def _read_configured_address(self, tag: bytes) -> str:
        configured_data = self._cached_or_retrieve_eim_metadata(
            "euicc_configured_data",
            bytes.fromhex("BF3C00"),
            "EIM: GetEuiccConfiguredData",
        )
        try:
            root_tag, root_value, _, _ = self._read_tlv(configured_data, 0)
        except Exception:
            return ""
        if root_tag != bytes.fromhex("BF3C"):
            return ""
        offset = 0
        while offset < len(root_value):
            try:
                tag_bytes, field_value, _, offset = self._read_tlv(root_value, offset)
            except Exception:
                return ""
            if tag_bytes == tag:
                return field_value.decode("utf-8", errors="replace").strip()
        return ""

    def _point_profile_provider_at(self, rsp_server_address: str) -> None:
        if self.profile_provider is not None and hasattr(self.profile_provider, "set_base_url"):
            base_url = self._profile_download_provider_base_url(rsp_server_address)
            if len(base_url) > 0:
                self.profile_provider.set_base_url(base_url)

    def _note_triggered_download_failure(self, text: str) -> None:
        """A download an eIM package started failed: the poll goes on, the command fails at its end."""
        print(f"[*] {text}")
        self._eim_poll_download_failures = int(getattr(self, "_eim_poll_download_failures", 0)) + 1
        self._eim_poll_last_download_failure = text

    def _run_triggered_profile_download(self, parsed: Any, smdp_address: str, matching_id: str) -> bytes:
        self._point_profile_provider_at(smdp_address)
        # A ProfileInstallationResult left by an earlier download in this
        # session is not this trigger's result.
        self.state.load_bpp_response = b""
        answer = None
        try:
            answer = self._run_flow_for_trigger(matching_id, smdp_address)
        except Exception as error:
            self._note_triggered_download_failure(f"eIM-triggered profile download failed: {error}")
        if answer is not None:
            print(f"[!] {smdp_address} answered as an SM-DS where the trigger named an SM-DP+; nothing was downloaded.")
        return self._profile_download_trigger_result(parsed)

    def _run_flow_for_trigger(self, matching_id: str, smdp_address: str) -> Optional[EventRetrievalAnswer]:
        """run_flow for a profile download trigger, where an SM-DS answer is an outcome and no failure.

        Returns what the SM-DS answered, or None when the flow ran as a
        download. Exceptions of the flow pass through. Any other caller of
        run_flow asked for a download: there the same answer raises.
        """
        self._event_retrieval = None
        self._download_error_response = b""
        expected = getattr(self, "_event_retrieval_expected", False)
        trigger_flow = getattr(self, "_profile_download_trigger_flow", False)
        self._event_retrieval_expected = True
        self._profile_download_trigger_flow = True
        try:
            self.run_flow(matching_id=matching_id, smdp_address=smdp_address)
        finally:
            self._event_retrieval_expected = expected
            self._profile_download_trigger_flow = trigger_flow
        answer = self._event_retrieval
        self._event_retrieval = None
        return answer

    def _run_event_retrieval_trigger(self, parsed: Any) -> bytes:
        """contactSmds (SGP.32 v1.3 §2.11.1.3): an Event Retrieval at the SM-DS, then what its records ask for.

        The SM-DS is the one the trigger names, else the eUICC's Root SM-DS.
        With neither, data the IPA needs is missing: the procedure stops
        (§3.9.2.2 step 2) and the eIM is told invalidPackageFormat, as for
        contactDefaultSmdp without a default SM-DP+ (§3.2.3.1 step 3). The
        retrieval runs over ES11 with this IPA in the LPA's role (§3.9.2.1), or
        through the eIM (§3.9.2.2) when YGGDRASIM_IPA_INDIRECT_DOWNLOAD asks.
        """
        address = str(getattr(parsed, "smds_address", "") or "").strip()
        named_by = "named by the eIM"
        if len(address) == 0:
            address = self._read_root_smds_address()
            named_by = "the eUICC's Root SM-DS"
        if len(address) == 0:
            return self._reject_malformed_profile_download_trigger(
                parsed, "contactSmds requested but neither the trigger nor the eUICC names an SM-DS address"
            )
        if _indirect_download_preferred() and self._ipa_declares_feature(IPA_FEATURE_INDIRECT):
            return self._run_indirect_profile_download(parsed, smdp_address=address, event_retrieval=True)
        print(f"[*] Profile download trigger: contactSmds -> {address} ({named_by}); running the Event Retrieval.")
        return self._run_direct_event_retrieval(parsed, address)

    def _run_direct_event_retrieval(self, parsed: Any, smds_address: str) -> bytes:
        """Event Retrieval by the IPA (SGP.32 v1.3 §3.9.2.1), the LPA's part of SGP.22 v3.1 §3.6.2.

        The Common Mutual Authentication runs against the SM-DS without a
        Matching ID (step 1, case a) and AuthenticateClient answers the Event
        Records (step 8). They are taken in the order received, one download
        each at the record's RSP Server with its EventID as Matching ID (step
        10), until one installs no Profile. ProfileDownloadTriggerResult has
        room for one result (SGP.32 v1.3 §2.11.2.3): it reports the last
        download tried, and profileDownloadError when the SM-DS could not be
        asked or held no Event Record. Not followed: a record that leads to
        another SM-DS (a cascaded Event, case b) and signed Event Records.
        """
        self._point_profile_provider_at(smds_address)
        self.state.load_bpp_response = b""
        try:
            answer = self._run_flow_for_trigger("", smds_address)
        except Exception as error:
            # Reported like a failed triggered download: the poll goes on and the eIM is told.
            self._note_triggered_download_failure(f"Event Retrieval at {smds_address} failed: {error}")
            return self._profile_download_trigger_result(parsed)
        if answer is None:
            print(f"[!] {smds_address} did not answer as an SM-DS: no Event Records came back.")
            return self._profile_download_trigger_result(parsed)
        events = answer.events
        if len(events) == 0:
            print(f"[*] Event Retrieval at {smds_address}: no Event Record for this eUICC.")
            return self._profile_download_trigger_result(parsed)
        print(f"[+] Event Retrieval at {smds_address}: {len(events)} Event Record(s).")
        for index, (event_id, rsp_server_address) in enumerate(events, start=1):
            print(
                f"[*] Event Record {index} of {len(events)}: EventID {event_id!r} at {rsp_server_address}; "
                "running SGP.22 profile download."
            )
            if self._run_event_record_download(event_id, rsp_server_address) is False:
                if index < len(events):
                    print(f"[!] {len(events) - index} Event Record(s) left untried after that.")
                break
        return self._profile_download_trigger_result(parsed)

    def _run_event_record_download(self, event_id: str, rsp_server_address: str) -> bool:
        """The download one Event Record asks for; True when it installed a Profile."""
        self._point_profile_provider_at(rsp_server_address)
        self.state.load_bpp_response = b""
        try:
            answer = self._run_flow_for_trigger(event_id, rsp_server_address)
        except Exception as error:
            self._note_triggered_download_failure(
                f"Download for EventID {event_id!r} at {rsp_server_address} failed: {error}"
            )
            return False
        if answer is not None:
            print(
                f"[!] {rsp_server_address} answered EventID {event_id!r} as an SM-DS: a cascaded Event Record, "
                "which this IPA does not follow."
            )
            return False
        result = bytes(getattr(self.state, "load_bpp_response", b"") or b"")
        if self._is_terminal_profile_installation_result(result) is False:
            return False
        return self._is_failed_profile_installation_result(result) is False

    def _run_indirect_profile_download(
        self,
        parsed: Any,
        smdp_address: str = "",
        matching_id: str = "",
        *,
        event_retrieval: bool = False,
    ) -> bytes:
        """The download of SGP.32 v1.3 §3.2.3.2: same eUICC steps, the SM-DP+ reached through the eIM.

        The eIM of the poll round that delivered the trigger relays every step;
        with no Activation Code here it supplies the SM-DP+ and the Matching ID.
        The same first steps are an Event Retrieval by the eIM (§3.9.2.2) when
        the address is an SM-DS (*event_retrieval*), or when the eIM, holding
        the download data of an empty trigger, takes them to one: its
        AuthenticateClient answer then ends the session.
        """
        from SCP11.live.indirect_download import EsipaProfileProvider

        request = getattr(self, "_active_eim_poll_request", None)
        eim_fqdn = str(getattr(request, "eim_fqdn", "") or "").strip()
        client = self.profile_provider
        if client is None or not hasattr(client, "post_esipa") or not eim_fqdn:
            return self._refuse_profile_download_trigger(
                parsed, "no eIM connection to relay the indirect profile download through"
            )
        provider = EsipaProfileProvider(
            client,
            eim_fqdn=eim_fqdn,
            pinned_tls_public_key_data=bytes(getattr(request, "trusted_tls_public_key_data", b"") or b""),
            eim_transaction_id=bytes(getattr(parsed, "eim_transaction_id", b"") or b""),
        )
        target = smdp_address or "the SM-DP+ the eIM names"
        if event_retrieval:
            print(f"[*] Profile download trigger: contactSmds -> {target}; Event Retrieval through eIM {eim_fqdn}.")
        else:
            print(f"[*] Profile download trigger: indirect download through eIM {eim_fqdn} to {target}.")
        self.state.load_bpp_response = b""
        self.profile_provider = provider
        self._indirect_download_active = True
        answer = None
        try:
            answer = self._run_flow_for_trigger(matching_id, smdp_address)
        except Exception as error:
            what = "Event Retrieval through the eIM" if event_retrieval else "indirect profile download"
            self._note_triggered_download_failure(f"eIM-triggered {what} failed: {error}")
        finally:
            self.profile_provider = client
            self._indirect_download_active = False
        if answer is not None:
            return self._after_event_retrieval_by_eim(answer)
        return self._profile_download_trigger_result(parsed)

    def _after_event_retrieval_by_eim(self, answer: EventRetrievalAnswer) -> bytes:
        """What follows the eIM's Event Retrieval answer (SGP.32 v1.3 §3.9.2.2 step 14).

        The eIM keeps the Event Records; this IPA got the SM-DS transactionId
        and, when the eIM wants a download started, a
        ProfileDownloadTriggerRequest. That trigger is run like one from an eIM
        Package, and its result goes to the eIM under its own eimTransactionId.
        For the package that asked for the retrieval no eIM Package Result is
        owed: ProfileDownloadTriggerResult reports a direct download
        (§2.11.2.3), the eIM ran this retrieval itself, and nothing was
        downloaded or failed on its account.
        """
        trigger = bytes(answer.trigger or b"")
        if len(trigger) == 0:
            print("[+] Event Retrieval by the eIM completed; its answer carries no profile download trigger.")
            return self._no_eim_package_result("the eIM ran the Event Retrieval and holds its outcome")
        if int(getattr(self, "_event_retrieval_trigger_depth", 0) or 0) >= MAX_EVENT_RETRIEVAL_TRIGGER_DEPTH:
            print(
                "[!] Event Retrieval by the eIM completed inside a download an Event Retrieval started; "
                "the profile download trigger in its answer is not run."
            )
            return self._no_eim_package_result("a second Event Retrieval in a row is not followed")
        try:
            nested = parse_eim_package(trigger)
        except Exception as error:
            print(f"[!] Event Retrieval by the eIM completed; the trigger in its answer does not parse ({error}).")
            return self._no_eim_package_result("the trigger in the eIM's Event Retrieval answer does not parse")
        if nested.package_type != TYPE_PROFILE_DOWNLOAD_TRIGGER:
            print(
                "[!] Event Retrieval by the eIM completed; its answer carries "
                f"{nested.package_type}, not a profile download trigger."
            )
            return self._no_eim_package_result("the eIM's Event Retrieval answer carries no profile download trigger")
        print("[+] Event Retrieval by the eIM completed; running the profile download trigger in its answer.")
        self._event_retrieval_trigger_depth = int(getattr(self, "_event_retrieval_trigger_depth", 0) or 0) + 1
        try:
            return self._handle_profile_download_trigger(nested)
        finally:
            self._event_retrieval_trigger_depth -= 1

    def _no_eim_package_result(self, reason: str) -> bytes:
        """Mark the eIM Package being relayed as one that owes the eIM no result; the poll round reads it."""
        self._no_eim_package_result_owed = str(reason or "no result is owed")
        self.state.eim_package_response = b""
        return b""

    def _profile_download_trigger_result(self, parsed: Any) -> bytes:
        last_response = getattr(self.state, "load_bpp_response", b"") or b""
        if len(last_response) == 0:
            # SGP.32 v1.3 §2.11.2.3: without a ProfileInstallationResult the
            # IPA returns profileDownloadError, with the error response it met.
            error_response = bytes(getattr(self, "_download_error_response", b"") or b"")
            last_response = self._build_profile_download_trigger_result_error(
                eim_transaction_id=parsed.eim_transaction_id,
                error_reason=127,
                error_response=error_response,
            )
            with_response = " with errorResponse" if error_response else ""
            print(
                "[!] No ProfileInstallationResult from the download; returning ProfileDownloadTriggerResult "
                f"profileDownloadError undefinedError(127){with_response} to eIM: {last_response.hex().upper()}"
            )
        eim_response = self._build_profile_download_trigger_result_tlv(
            card_response=last_response,
            eim_transaction_id=parsed.eim_transaction_id,
        )
        self.state.eim_package_response = eim_response
        return eim_response

    def _build_package_data_response(self, parsed_package: Any, log_name: str) -> bytes:
        print("[*] Handling package data request locally.")
        requested_tags = tuple(getattr(parsed_package, "requested_tags", ()) or ())
        request_token = bytes(getattr(parsed_package, "request_token", b"") or b"")
        notification_seq_number = getattr(parsed_package, "notification_seq_number", None)
        notification_profile_management_operation = bytes(
            getattr(parsed_package, "notification_profile_management_operation", b"") or b""
        )
        euicc_package_result_seq_number = getattr(parsed_package, "euicc_package_result_seq_number", None)
        if isinstance(notification_seq_number, int) is False:
            notification_seq_number = None
        if isinstance(euicc_package_result_seq_number, int) is False:
            euicc_package_result_seq_number = None
        requested_tag_set = set(requested_tags)

        euicc_info1 = b""
        euicc_info2 = b""
        configured_data = b""
        eim_configuration_data = b""
        certs_data = b""
        pending_notification_list = b""
        euicc_package_result_list = b""

        requested_eim_id = self._resolve_package_data_request_eim_id(parsed_package)

        if bytes.fromhex("BF20") in requested_tag_set:
            euicc_info1 = self._retrieve_es10b_data(bytes.fromhex("BF2000"), f"{log_name}: GetEuiccInfo1")
        if bytes.fromhex("BF22") in requested_tag_set:
            euicc_info2 = self._retrieve_es10b_data(bytes.fromhex("BF2200"), f"{log_name}: GetEuiccInfo2")
        if b"\x81" in requested_tag_set or b"\x83" in requested_tag_set:
            configured_data = self._retrieve_es10b_data(bytes.fromhex("BF3C00"), f"{log_name}: GetEuiccConfiguredData")
        if b"\x84" in requested_tag_set:
            eim_configuration_data = self._retrieve_es10b_data(bytes.fromhex("BF5500"), f"{log_name}: GetEimConfigurationData")
        if b"\xA5" in requested_tag_set or b"\xA6" in requested_tag_set:
            certs_data = self._retrieve_es10b_data(
                self._build_get_certs_request_payload(
                    bytes(getattr(parsed_package, "euicc_ci_pkid_to_be_used", b"") or b"")
                ),
                f"{log_name}: GetCerts",
            )
        if b"\xA0" in requested_tag_set:
            pending_notification_list = self._retrieve_es10b_data(
                self._build_retrieve_notification_request_payload(
                    notification_seq_number,
                    notification_profile_management_operation,
                ),
                f"{log_name}: RetrieveNotificationsList",
            )
        if b"\xA2" in requested_tag_set:
            euicc_package_result_list = self._retrieve_es10b_data(
                self._build_retrieve_euicc_package_result_request_payload(),
                f"{log_name}: RetrieveEuiccPackageResults",
            )

        eim_entry = self._extract_eim_entry_bytes_for_request(
            eim_configuration_data,
            requested_eim_id,
        )

        response_items = {}
        for requested_tag in requested_tags:
            raw_field = b""

            if requested_tag == b"\xA0":
                raw_field = self._extract_notification_list_item(pending_notification_list)
            elif requested_tag == b"\x81":
                raw_field = self._build_text_item_from_source(configured_data, b"\x80", b"\x81")
            elif requested_tag == b"\xA2":
                raw_field = self._filter_euicc_package_result_list_item(
                    self._extract_euicc_package_result_list_item(euicc_package_result_list),
                    euicc_package_result_seq_number,
                )
            elif requested_tag == bytes.fromhex("BF20"):
                raw_field = euicc_info1
            elif requested_tag == bytes.fromhex("BF22"):
                raw_field = euicc_info2
            elif requested_tag == b"\x83":
                raw_field = self._build_text_item_from_source(configured_data, b"\x81", b"\x83")
            elif requested_tag == b"\x84":
                raw_field = self._find_first_raw_tlv_recursive(eim_entry, b"\x84")
            elif requested_tag == b"\xA5":
                raw_field = self._find_first_raw_tlv_recursive(certs_data, b"\xA5")
            elif requested_tag == b"\xA6":
                raw_field = self._find_first_raw_tlv_recursive(certs_data, b"\xA6")
            elif requested_tag == b"\xA8":
                raw_field = self._build_ipa_capabilities_item()
            elif requested_tag == b"\xA9":
                raw_field = self._build_device_information_item()

            if len(raw_field) > 0:
                response_items[requested_tag] = raw_field

        if len(request_token) > 0:
            response_items[b"\x87"] = self._wrap_tlv(b"\x87", request_token)

        body = b""
        response_order = [
            b"\xA0",
            b"\x81",
            b"\xA2",
            bytes.fromhex("BF20"),
            bytes.fromhex("BF22"),
            b"\x83",
            b"\x84",
            b"\xA5",
            b"\xA6",
            b"\x87",
            b"\xA8",
            b"\xA9",
        ]
        for tag in response_order:
            item = response_items.get(tag, b"")
            if len(item) > 0:
                body += item

        package_data = self._wrap_tlv(b"\xA0", body)
        return self._wrap_tlv(bytes.fromhex("BF52"), package_data)

    def _resolve_package_data_request_eim_id(self, parsed_package: Any) -> str:
        parsed_eim_id = str(getattr(parsed_package, "eim_id", "") or "").strip()
        if len(parsed_eim_id) > 0:
            return parsed_eim_id
        request = getattr(self, "_current_eim_poll_request", None)
        if request is None:
            return ""
        return str(getattr(request, "eim_id", "") or "").strip()

    def _extract_notification_list_item(self, response: bytes) -> bytes:
        raw_field = self._extract_choice_item(response, b"\xA0")
        if len(raw_field) == 0:
            return b""
        return raw_field

    def _extract_euicc_package_result_list_item(self, response: bytes) -> bytes:
        raw_field = self._extract_choice_item(response, b"\xA2")
        if len(raw_field) == 0:
            return self._wrap_tlv(b"\xA2", b"")
        return raw_field

    def _filter_euicc_package_result_list_item(self, raw_field: bytes, seq_number: Optional[int]) -> bytes:
        """Narrow an 'A2' euiccPackageResultList to one sequence number.

        SGP.32 §2.11.1.2: searchCriteriaEuiccPackageResult selects the single
        stored eUICC Package Result carrying that sequence number. ES10b has
        no equivalent filter, so the whole list comes back from the eUICC and
        the IPA drops the entries that do not match.
        """
        if isinstance(seq_number, int) is False or len(raw_field) == 0:
            return raw_field
        try:
            _, list_value, _, _ = self._read_tlv(raw_field, 0)
        except Exception:
            return raw_field
        kept = b""
        offset = 0
        while offset < len(list_value):
            try:
                _, entry_value, entry_raw, next_offset = self._read_tlv(list_value, offset)
            except Exception:
                break
            if self._euicc_package_result_seq_number(entry_value) == seq_number:
                kept += entry_raw
            offset = next_offset
        return self._wrap_tlv(b"\xA2", kept)

    def _euicc_package_result_seq_number(self, entry_value: bytes) -> Optional[int]:
        """Read seqNumber [3] out of one EuiccPackageResult entry.

        The entry arrives either inside its 'BF51' CHOICE tag or as the bare
        'A0' euiccPackageResultSigned alternative. Only the signed result
        carries a sequence number; both error variants are skipped.
        """
        try:
            first_tag, first_value, _, _ = self._read_tlv(entry_value, 0)
        except Exception:
            return None
        if first_tag == b"\xA0":
            try:
                first_tag, first_value, _, _ = self._read_tlv(first_value, 0)
            except Exception:
                return None
        if first_tag != b"\x30":
            return None
        offset = 0
        while offset < len(first_value):
            try:
                tag_bytes, field_value, _, next_offset = self._read_tlv(first_value, offset)
            except Exception:
                break
            if tag_bytes == b"\x83" and len(field_value) > 0:
                return int.from_bytes(field_value, "big", signed=False)
            offset = next_offset
        return None

    def _build_text_item_from_source(self, source_data: bytes, source_tag: bytes, output_tag: bytes) -> bytes:
        value = self._find_first_tlv_value_recursive(source_data, source_tag)
        if len(value) == 0:
            return self._wrap_tlv(output_tag, b"")
        return self._wrap_tlv(output_tag, value)

    def _build_ipa_capabilities_item(self) -> bytes:
        raw_capabilities = getattr(self.cfg, "IPA_CAPABILITIES_BER_TLV", b"")
        if isinstance(raw_capabilities, bytes):
            if len(raw_capabilities) == 0:
                raw_capabilities = self._default_ipa_capabilities_value()
            return self._wrap_tlv(b"\xA8", raw_capabilities)
        if isinstance(raw_capabilities, str):
            text = raw_capabilities.strip()
            if len(text) == 0:
                return self._wrap_tlv(b"\xA8", self._default_ipa_capabilities_value())
            try:
                return self._wrap_tlv(b"\xA8", bytes.fromhex(text))
            except ValueError:
                return self._wrap_tlv(b"\xA8", text.encode("utf-8"))
        return self._wrap_tlv(b"\xA8", self._default_ipa_capabilities_value())

    def _build_device_information_item(self) -> bytes:
        include_device_info = bool(getattr(self.cfg, "IPA_INCLUDE_DEVICE_INFO_IN_EIM_DATA", False))
        if include_device_info is False:
            return b""
        tac = bytes(getattr(self.cfg, "TAC", b"") or b"")
        capabilities = dict(getattr(self.cfg, "CAPABILITIES", {}) or {})
        if len(tac) == 0:
            return b""
        imei = bytes(getattr(self.cfg, "IMEI", b"") or b"")
        device_info = PayloadBuilder.encode_device_info(
            {"tac": tac, "deviceCapabilities": capabilities, **({"imei": imei} if imei else {})}
        )
        if len(device_info) == 0:
            debug_print("[*] IPA eUICC data: deviceInfo left out, pySim's SGP.22 v3.1 module is unavailable.")
            return b""
        # IpaEuiccData deviceInfo [9] (SGP.32 v1.3 ASN.1 module): IMPLICIT on the SEQUENCE, so 'A9'
        # takes the place of DeviceInfo's '30' around the same members.
        _tag, value, _end, _next = self._read_tlv(device_info, 0)
        return self._wrap_tlv(b"\xA9", value)

    def _default_ipa_capabilities_value(self) -> bytes:
        # Direct and indirect downloads both run, and an empty trigger is taken:
        # the eIM keeps the download data (SGP.32 v1.3 §4.1, §2.11.1.3). With
        # minimizeEsipaBytes the eIM leaves transactionId out and truncates the
        # CI Public Key Identifier (§5.14.1); the ESipa provider reads the one
        # from serverSigned1 and expands the other. This IPA sends the full
        # forms, which §5.14.2 allows (re-encoding them is a SHOULD).
        ipa_features = self._encode_named_bit_string(
            [IPA_FEATURE_DIRECT, IPA_FEATURE_INDIRECT, IPA_FEATURE_EIM_DOWNLOAD_DATA_HANDLING, 5]
        )
        # ipaRetrieveHttps (0) always; ipaInjectHttps (2) while EIM-LISTEN serves HTTPS (§4.1).
        protocols = [0, 2] if self._inject_https_listening else [0]
        ipa_supported_protocols = self._encode_named_bit_string(protocols)
        return self._wrap_tlv(b"\x80", ipa_features) + self._wrap_tlv(b"\x81", ipa_supported_protocols)

    def _ipa_declares_feature(self, bit: int) -> bool:
        """Whether this IPA's IpaCapabilities ipaFeatures (tag '80' in 'A8') has *bit* set."""
        try:
            _tag, value, _end, _next = self._read_tlv(self._build_ipa_capabilities_item(), 0)
            offset = 0
            while offset < len(value):
                tag, field, _raw_end, offset = self._read_tlv(value, offset)
                if tag != b"\x80" or len(field) < 1:
                    continue
                bits = field[1:]
                index = bit // 8
                return index < len(bits) and bool(bits[index] & (0x80 >> (bit % 8)))
        except Exception:
            return False
        return False

    def _extract_first_eim_entry_bytes(self, response: bytes) -> bytes:
        try:
            root_tag, root_value, _, _ = self._read_tlv(response, 0)
        except Exception:
            return b""
        if root_tag != bytes.fromhex("BF55"):
            return b""
        entries = self._find_eim_entry_values(root_value)
        if len(entries) == 0:
            return b""
        return entries[0]

    @staticmethod
    def _normalize_eim_identifier(value: str) -> str:
        return str(value or "").strip().casefold()

    def _extract_eim_entry_bytes_for_request(self, response: bytes, eim_id: str) -> bytes:
        try:
            root_tag, root_value, _, _ = self._read_tlv(response, 0)
        except Exception:
            return b""
        if root_tag != bytes.fromhex("BF55"):
            return b""
        entries = self._find_eim_entry_values(root_value)
        if len(entries) == 0:
            return b""
        target_eim_id = self._normalize_eim_identifier(eim_id)
        if len(target_eim_id) == 0:
            return entries[0]
        for entry_value in entries:
            try:
                entry = self._decode_eim_configuration_entry(entry_value)
            except Exception:
                continue
            entry_eim_id = self._normalize_eim_identifier(str(entry.get("eim_id", "")))
            if entry_eim_id == target_eim_id:
                return entry_value
        debug_print(
            "[*] GetEuiccData: no BF55 eIM entry matched requester "
            f"eimId={eim_id}; omitting entry-scoped fields."
        )
        return b""

    def _find_first_raw_tlv_recursive(self, data: bytes, target_tag: bytes) -> bytes:
        if len(data) == 0:
            return b""
        try:
            tag_bytes, value, raw_tlv, _ = self._read_tlv(data, 0)
        except Exception:
            tag_bytes = b""
            value = data
            raw_tlv = b""
        if tag_bytes == target_tag and len(raw_tlv) > 0:
            return raw_tlv
        offset = 0
        while offset < len(data):
            try:
                tag_bytes, value, raw_tlv, next_offset = self._read_tlv(data, offset)
            except Exception:
                break
            if tag_bytes == target_tag:
                return raw_tlv
            if self._is_constructed_tag(tag_bytes):
                nested = self._find_first_raw_tlv_recursive(value, target_tag)
                if len(nested) > 0:
                    return nested
            offset = next_offset
        return b""

    def _find_first_tlv_value_recursive(self, data: bytes, target_tag: bytes) -> bytes:
        raw_tlv = self._find_first_raw_tlv_recursive(data, target_tag)
        if len(raw_tlv) == 0:
            return b""
        try:
            _, value, _, _ = self._read_tlv(raw_tlv, 0)
        except Exception:
            return b""
        return value

    def _unwrap_single_tlv_value(self, data: bytes, expected_tag: bytes) -> bytes:
        if len(data) == 0:
            return b""
        try:
            tag_bytes, value, raw_tlv, _ = self._read_tlv(data, 0)
        except Exception:
            return b""
        if tag_bytes != expected_tag:
            return b""
        if raw_tlv != data:
            return b""
        return value

    def _extract_choice_item(self, response: bytes, expected_choice_tag: bytes) -> bytes:
        if len(response) == 0:
            return b""
        try:
            root_tag, root_value, _, _ = self._read_tlv(response, 0)
        except Exception:
            return b""
        if root_tag != bytes.fromhex("BF2B"):
            return b""
        try:
            choice_tag, _, choice_raw, _ = self._read_tlv(root_value, 0)
        except Exception:
            return b""
        if choice_tag != expected_choice_tag:
            return b""
        return choice_raw

    def _encode_named_bit_string(self, bit_positions: list) -> bytes:
        if len(bit_positions) == 0:
            return b"\x00"
        highest_bit = max(int(position) for position in bit_positions if int(position) >= 0)
        byte_length = (highest_bit // 8) + 1
        payload = bytearray(byte_length)
        for position in bit_positions:
            bit_index = int(position)
            if bit_index < 0:
                continue
            byte_index = bit_index // 8
            bit_in_byte = bit_index % 8
            payload[byte_index] |= 0x80 >> bit_in_byte
        unused_bits = (8 - ((highest_bit % 8) + 1)) % 8
        return bytes([unused_bits]) + bytes(payload)

    def _segment_card_package(self, payload: bytes) -> list:
        if len(payload) == 0:
            return []
        try:
            tag_bytes, _, _, _ = self._read_tlv(payload, 0)
        except Exception:
            return [payload]
        if tag_bytes == bytes.fromhex("BF36"):
            return self._segment_bound_profile_package(payload)
        return [payload]

    def _decode_ascii_or_hex(self, value: bytes) -> str:
        if len(value) == 0:
            return ""
        try:
            text = value.decode("utf-8")
        except UnicodeDecodeError:
            return value.hex().upper()
        if text.isprintable():
            return text
        return value.hex().upper()

    def _decode_small_value(self, value: bytes) -> str:
        if len(value) == 0:
            return ""
        if len(value) == 1:
            return str(value[0])
        return value.hex().upper()

    def _phase_load_credentials(self) -> None:
        print("\n[*] Phase: Load Credentials")
        if self.cfg.BACKEND_MODE == BACKEND_MODE_LOCAL_SGP26:
            self._ensure_local_credentials_loaded()
            print("[+] Local DP credentials loaded for SGP.26 simulation.")
            return

        if self._local_fallback_enabled():
            try:
                self._ensure_local_credentials_loaded()
                print("[+] Remote DP mode with local fallback enabled (credentials loaded).")
            except Exception as error:
                print(f"[*] Remote DP mode; local fallback unavailable ({error}).")
            return

        print("[*] Remote DP mode. Using provider-managed credentials only.")

    def _phase_authentication_seed(self, matching_id: str, smdp_address: str) -> dict:
        print("\n[*] Phase: Authentication Seed")
        euicc_info1 = self._send_es10b_store_data(
            bytes.fromhex("BF2000"),
            "HANDSHAKE: GetEuiccInfo1",
            allow_stk_retry=True,
        )
        self._phase_smdp_card_challenge()

        auth_seed = self._initiate_authentication_with_provider(
            euicc_info1,
            smdp_address=smdp_address,
        )
        # An eIM that keeps the Activation Code names the Matching ID itself
        # (SGP.32 v1.3 §3.2.3.2 step 11).
        auth_seed["matching_id"] = matching_id or str(auth_seed.get("provider_matching_id", "") or "")
        return auth_seed

    def _phase_smdp_card_challenge(self) -> None:
        challenge_response = self._send_es10b_store_data(
            bytes.fromhex("BF2E00"),
            "HANDSHAKE: GetEuiccChallenge",
            allow_stk_retry=True,
        )
        if len(challenge_response) < 16:
            self.state.card_challenge = b""
            raise RuntimeError("GetEuiccChallenge response too short for SMDP+ authentication.")
        self.state.card_challenge = challenge_response[-16:]
        print(f"[+] Card Challenge: {self.state.card_challenge.hex().upper()}")

    def _initiate_authentication_with_provider(self, euicc_info1: bytes, smdp_address: str) -> dict:
        can_use_provider = self.profile_provider is not None
        if can_use_provider is False:
            if self._local_fallback_enabled() is False:
                raise RuntimeError("No profile provider configured and local fallback is disabled.")
            return self._build_local_auth_seed(smdp_address=smdp_address)

        request_obj = InitiateAuthenticationRequest(
            euicc_challenge=self._b64encode(self.state.card_challenge),
            euicc_info1=self._b64encode(euicc_info1),
            smdp_address=smdp_address,
            euicc_ci_pkid_hint=str(getattr(self.state, "current_euicc_ci_pkid", "")).strip(),
        )
        try:
            response = self.profile_provider.initiate_authentication(request_obj)
        except NotImplementedError:
            if self._local_fallback_enabled() is False:
                raise RuntimeError("Provider initiateAuthentication not implemented and local fallback is disabled.")
            print("[*] Provider initiateAuthentication not implemented, using local fallback.")
            return self._build_local_auth_seed(smdp_address=smdp_address)
        except Exception as error:
            if self._local_fallback_enabled() is False:
                raise RuntimeError(f"Provider initiateAuthentication failed: {error}")
            print(f"[*] Provider initiateAuthentication failed ({error}), using local fallback.")
            return self._build_local_auth_seed(smdp_address=smdp_address)

        server_signed1_bytes = self._decode_string_payload(response.server_signed1)
        server_signature1 = self._decode_string_payload(response.server_signature1)
        server_certificate_bytes = self._decode_string_payload(response.server_certificate)
        ci_pk_id = self._decode_ci_pk_id_payload(response.euicc_ci_pkid_to_be_used)
        provider_transaction_id = str(response.transaction_id).strip()
        transaction_id = self._decode_string_payload(provider_transaction_id)

        has_required_fields = True
        if len(server_signed1_bytes) == 0:
            has_required_fields = False
        if len(server_signature1) == 0:
            has_required_fields = False
        if len(server_certificate_bytes) == 0:
            has_required_fields = False
        if len(transaction_id) == 0:
            has_required_fields = False

        if has_required_fields is False:
            if self._local_fallback_enabled() is False:
                raise RuntimeError("Provider initiateAuthentication response incomplete.")
            print("[*] Provider initiateAuthentication response incomplete, using local fallback.")
            return self._build_local_auth_seed(smdp_address=smdp_address)

        self._validate_provider_server_certificate(server_certificate_bytes, ci_pk_id)
        self.state.provider_transaction_id = provider_transaction_id
        self.state.transaction_id = transaction_id
        return {
            "server_signed1": server_signed1_bytes,
            "server_signature1": server_signature1,
            "server_certificate": server_certificate_bytes,
            "root_ci_id": ci_pk_id,
            "provider_matching_id": str(getattr(response, "matching_id", None) or ""),
        }

    def _build_local_auth_seed(self, smdp_address: str) -> dict:
        self._ensure_local_credentials_loaded()
        signed1, transaction_id, server_challenge = CryptoEngine.generate_server_challenges(
            self.state.card_challenge,
            smdp_address,
        )
        self.state.transaction_id = transaction_id
        self.state.provider_transaction_id = self._b64encode(transaction_id)
        self.state.server_challenge = server_challenge
        signature = CryptoEngine.sign_asn1(signed1, self.key_auth)
        return {
            "server_signed1": signed1,
            "server_signature1": signature,
            "server_certificate": self.cert_auth,
            "root_ci_id": self.cfg.ROOT_CI_ID,
        }

    def _phase_authenticate_server(self, auth_seed: dict, matching_id: str) -> None:
        print("\n[*] Phase: Authenticate Server with eUICC")
        ctx_params = {
            "matchingId": matching_id,
            "deviceInfo": {
                "tac": self.cfg.TAC,
                "deviceCapabilities": self.cfg.CAPABILITIES,
            },
        }
        payload = PayloadBuilder.build_auth_server(
            signed1=auth_seed["server_signed1"],
            signature=auth_seed["server_signature1"],
            cert=auth_seed["server_certificate"],
            ctx_params=ctx_params,
            root_ci_id=auth_seed["root_ci_id"],
        )
        try:
            self._ctx_params1_without_matching_id = immediate_enable.matching_id_missing(payload)
        except ValueError:
            # Not read: no ImmediateEnable is asked, and the reason says it was not read.
            self._ctx_params1_without_matching_id = None
        response = self.apdu_channel.send_chunked(
            self._current_es10b_store_data_cla(),
            0xE2,
            0x91,
            0x00,
            payload,
            "AUTH: AuthenticateServer",
        )
        self._parse_authenticate_server_response(response)
        self.state.authenticate_server_response_b64 = self._b64encode(response)

    def _parse_authenticate_server_response(self, data: bytes) -> None:
        print("\n[*] Parsing Auth Response...")
        if data[:2] != b"\xBF\x38":
            raise ValueError("Invalid Response Tag (Expected BF38)")

        try:
            decoded = decode_authenticate_server_response(data)
        except Exception:
            decoded = None

        if isinstance(decoded, tuple) and len(decoded) == 2:
            choice_name, choice_value = decoded
            if choice_name == "authenticateResponseError":
                self._keep_download_error_response(data)
                error_detail = self._extract_error_details_from_decoded(choice_value)
                if len(error_detail) > 0:
                    raise PermissionError(f"Server Auth Refused by Card. {error_detail}")
                raise PermissionError("Server Auth Refused by Card (decoded error response)")

            if choice_name == "authenticateResponseOk" and isinstance(choice_value, dict):
                self.state.euicc_signed1 = self._extract_euicc_signed1(data)
                euicc_signature1 = choice_value.get("euiccSignature1", b"")
                if isinstance(euicc_signature1, bytes):
                    self.state.euicc_signature1 = euicc_signature1
                    preview = self.state.euicc_signature1.hex()[:32]
                    print(f"[+] Captured euiccSignature1: {preview}...")
                    return

        choice_kind, choice_payload = self._extract_choice_payload(data)
        if choice_kind == "error":
            self._keep_download_error_response(data)
            error_detail = self._decode_authenticate_server_error_constructed(choice_payload)
            if len(error_detail) > 0:
                raise PermissionError(f"Server Auth Refused by Card. {error_detail}")
            raise PermissionError("Server Auth Refused by Card (error response)")

        if choice_kind == "ok":
            if self._parse_authenticate_server_ok_fallback(choice_payload):
                return

        preview = data.hex().upper()
        if len(preview) > 120:
            preview = preview[:120] + "..."
        raise ValueError(f"Could not parse AuthenticateServer response. Raw={preview}")

    def _parse_authenticate_server_ok_fallback(self, payload: bytes) -> bool:
        try:
            first_tag, first_value, first_raw, offset = self._read_tlv(payload, 0)
            if first_tag != b"\x30":
                return False

            second_tag, second_value, _, offset = self._read_tlv(payload, offset)
            if second_tag != bytes.fromhex("5F37"):
                return False

            # Optional certificates follow. We do not need to parse them here
            # to continue the remote ES9 flow; the raw AuthenticateServer response
            # is already preserved for authenticateClient.
            self.state.euicc_signed1 = first_raw
            self.state.euicc_signature1 = second_value
            preview = self.state.euicc_signature1.hex()[:32]
            print(f"[+] Captured euiccSignature1: {preview}...")
            return True
        except Exception:
            return False

    def _extract_choice_payload(self, payload: bytes) -> tuple:
        if len(payload) == 0:
            return "", b""
        try:
            _, root_value, _, _ = self._read_tlv(payload, 0)
            choice_tag, choice_value, _, _ = self._read_tlv(root_value, 0)
        except Exception:
            return "", b""
        # AuthenticateServerResponse alternatives are context-specific [0] and
        # [1] (SGP.22 v3.1 section 5.7.13); an APPLICATION-class tag is not one.
        if choice_tag == b"\xA1":
            return "error", choice_value
        if choice_tag == b"\xA0":
            return "ok", choice_value
        return "", b""

    def _decode_authenticate_server_error_constructed(self, payload: bytes) -> str:
        details = self._collect_small_integer_tlvs(payload)
        if len(details) == 0:
            return "AuthenticateResponseError (constructed) received."
        return "AuthenticateResponseError (constructed) " + ", ".join(details)

    def _collect_small_integer_tlvs(self, data: bytes) -> list:
        details = []
        index = 0
        while index < len(data):
            tag = data[index]
            index += 1
            length, len_size = self._decode_length(data, index)
            if len_size == 0:
                break
            index += len_size
            end = index + length
            if end > len(data):
                break
            value = data[index:end]
            index = end

            if len(value) == 0:
                continue
            if len(value) > 4:
                continue
            int_value = int.from_bytes(value, "big", signed=False)
            details.append(f"tag 0x{tag:02X}=0x{int_value:X}")
        return details

    def _decode_length(self, data: bytes, offset: int) -> tuple:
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
        length = int.from_bytes(data[offset + 1:end], "big")
        return length, 1 + count

    def _extract_euicc_signed1(self, authenticate_server_response: bytes) -> bytes:
        try:
            return extract_euicc_signed1(authenticate_server_response)
        except Exception as error:
            print(f"[*] pySim could not extract euiccSigned1 ({error}).")
            return b""

    def _read_tlv(self, data: bytes, offset: int):
        if offset >= len(data):
            raise ValueError("TLV offset out of range.")

        tag_start = offset
        offset += 1
        if data[tag_start] & 0x1F == 0x1F:
            while offset < len(data):
                current = data[offset]
                offset += 1
                if current & 0x80 == 0:
                    break
            else:
                raise ValueError("Truncated multi-byte tag.")

        tag_bytes = data[tag_start:offset]
        length, length_size = self._decode_length(data, offset)
        if length_size == 0:
            raise ValueError("Invalid TLV length.")

        value_start = offset + length_size
        value_end = value_start + length
        if value_end > len(data):
            raise ValueError("TLV value overruns input.")

        raw_tlv = data[tag_start:value_end]
        return tag_bytes, data[value_start:value_end], raw_tlv, value_end

    def _extract_euicc_signed2(self, prepare_download_response: bytes) -> bytes:
        try:
            return extract_euicc_signed2(prepare_download_response)
        except Exception as error:
            print(f"[*] pySim could not extract euiccSigned2 ({error}).")
            return b""

    def _validate_provider_server_certificate(self, server_certificate_bytes: bytes, ci_pk_id: bytes) -> None:
        bundle_path = ""
        provider = self.profile_provider
        if hasattr(provider, "resolve_provider_certificate_validation_bundle"):
            try:
                bundle_path = provider.resolve_provider_certificate_validation_bundle(
                    server_certificate_bytes,
                    trust_hint_ci_pkid=(
                        ci_pk_id.hex().upper()
                        if len(ci_pk_id) > 0
                        else str(getattr(self.state, "current_euicc_ci_pkid", "")).strip()
                    ),
                )
            except Exception as error:
                print(f"[*] Dynamic provider certificate bundle resolution failed ({error}).")
                bundle_path = ""
        if len(bundle_path) == 0:
            bundle_path = str(getattr(self.cfg, "ES9_CA_BUNDLE_PATH", "")).strip()
        if len(bundle_path) == 0:
            raise RuntimeError(
                "Provider certificate cannot be chain-verified: no CA bundle resolved. "
                "Configure ES9_CA_BUNDLE_PATH, or opt in to first-contact chain "
                "introspection with YGGDRASIM_SCP11_ALLOW_TLS_INTROSPECTION=1."
            )
        matched_subject = verify_certificate_against_ca_bundle(server_certificate_bytes, bundle_path)
        if len(matched_subject) == 0:
            # The helper returns "" rather than raising when pySim is absent,
            # which would otherwise read as a successful verification.
            raise RuntimeError(
                "Provider certificate chain verification did not run "
                f"(pySim unavailable); refusing bundle {bundle_path}."
            )
        print(f"[+] Provider certificate validated against CA bundle: {matched_subject}")
        try:
            role_note = check_rsp_role(server_certificate_bytes, SERVER_AUTH_ROLES, "RSP Server certificate")
        except ValueError as error:
            raise RuntimeError(str(error)) from error
        if len(role_note) > 0:
            print(f"[*] {role_note}")

        if len(ci_pk_id) == 0:
            return
        authority_key_id = get_certificate_authority_key_identifier(server_certificate_bytes)
        if len(authority_key_id) == 0:
            raise RuntimeError(
                "Provider certificate carries no Authority Key Identifier to match "
                "against euiccCiPKIdToBeUsed."
            )
        if authority_key_id != ci_pk_id:
            raise RuntimeError(
                "Provider certificate authority key identifier does not match euiccCiPKIdToBeUsed."
            )

    def _phase_prepare_download(self, smdp_address: str) -> None:
        print("\n[*] Phase: Prepare Download")
        remote_payload = self._get_prepare_download_payload_from_provider(smdp_address=smdp_address)
        if getattr(self, "_event_retrieval", None) is not None:
            # The server was an SM-DS: there is nothing to prepare, and local
            # signing must not stand in for a download nobody offered.
            return
        if remote_payload is None:
            if self._local_fallback_enabled() is False:
                raise RuntimeError("Provider authenticateClient did not return usable payload and local fallback is disabled.")
            self._ensure_local_credentials_loaded()
            payload = PayloadBuilder.build_prepare_download(
                self.state.transaction_id,
                self.state.euicc_signature1,
                self.cert_pb,
                self.key_pb,
            )
        else:
            payload = remote_payload

        response = self.apdu_channel.send_chunked(
            self._current_es10b_store_data_cla(),
            0xE2,
            0x91,
            0x00,
            payload,
            "DOWNLOAD: PrepareDownload",
        )
        self._parse_prepare_download_response(response)
        self.state.euicc_signed2 = self._extract_euicc_signed2(response)
        self.state.prepare_download_response_b64 = self._b64encode(response)
        print(f"[+] PrepareDownload Response: {response.hex()[:60]}...")

    def _get_prepare_download_payload_from_provider(self, smdp_address: str) -> Optional[bytes]:
        if self.profile_provider is None:
            if self._local_fallback_enabled() is False:
                raise RuntimeError("No profile provider configured for authenticateClient.")
            return None

        authenticate_request = AuthenticateClientRequest(
            transaction_id=self._encode_transaction_id(self.state.transaction_id),
            authenticate_server_response=self.state.authenticate_server_response_b64,
            smdp_address=smdp_address,
        )
        try:
            authenticate_response = self.profile_provider.authenticate_client(authenticate_request)
        except NotImplementedError:
            if self._local_fallback_enabled() is False:
                raise RuntimeError("Provider authenticateClient not implemented and local fallback is disabled.")
            if self.cfg.BACKEND_MODE == BACKEND_MODE_LOCAL_SGP26:
                print("[*] Local SGP.26 authenticateClient not available yet, fallback to local signing.")
            return None
        except Exception as error:
            if self._local_fallback_enabled() is False:
                if getattr(self, "_indirect_download_active", False) is True:
                    self._cancel_after_esipa_authenticate_client_error(error)
                raise RuntimeError(f"Provider authenticateClient failed: {error}") from error
            print(f"[*] Provider authenticateClient failed ({error}), fallback to local signing.")
            return None

        event_retrieval = self._event_retrieval_answer(authenticate_response)
        if event_retrieval is not None:
            self._event_retrieval = event_retrieval
            return None

        smdp_signed2_raw = self._decode_string_payload(authenticate_response.smdp_signed2)
        smdp_signature2_raw = self._decode_string_payload(authenticate_response.smdp_signature2)
        smdp_certificate_raw = self._decode_string_payload(authenticate_response.smdp_certificate)

        has_remote_payload = True
        if len(smdp_signed2_raw) == 0:
            has_remote_payload = False
        if len(smdp_signature2_raw) == 0:
            has_remote_payload = False
        if len(smdp_certificate_raw) == 0:
            has_remote_payload = False

        if has_remote_payload is False:
            if self._local_fallback_enabled() is False:
                raise RuntimeError("Provider authenticateClient returned incomplete payload.")
            return None

        if self._provider_certificate_payload_supported(smdp_certificate_raw) is False:
            if self._local_fallback_enabled() is False:
                raise RuntimeError("Provider authenticateClient payload parse failed: invalid smdpCertificate.")
            print("[*] Provider authenticateClient payload parse failed (invalid smdpCertificate), fallback to local signing.")
            return None
        try:
            role_note = check_rsp_role(smdp_certificate_raw, PROFILE_BINDING_ROLES, "CERT.DPpb.SIG")
        except ValueError as error:
            if self._local_fallback_enabled() is False:
                raise RuntimeError(str(error)) from error
            print(f"[*] {error} Fallback to local signing.")
            return None
        if len(role_note) > 0:
            print(f"[*] {role_note}")
        self.state.provider_smdp_certificate = smdp_certificate_raw
        try:
            return PayloadBuilder.build_prepare_download_remote(
                smdp_signed2_der=smdp_signed2_raw,
                smdp_signature2=smdp_signature2_raw,
                cert=smdp_certificate_raw,
            )
        except Exception as error:
            # smdpSigned2 is re-encoded through the ASN.1 spec, so a
            # truncated or malformed field from the provider surfaces as an
            # asn1tools error rather than a decode result. The invalid
            # smdpCertificate case a few lines up already falls back to
            # local signing; take the same route instead of unwinding the
            # whole flow with an upstream exception type.
            if self._local_fallback_enabled() is False:
                raise RuntimeError(
                    f"Provider authenticateClient payload build failed: {error}"
                ) from error
            print(
                f"[*] Provider authenticateClient payload build failed ({error}), "
                "fallback to local signing."
            )
            return None

    @staticmethod
    def _unexpected_event_retrieval_text(address: Any, answer: EventRetrievalAnswer) -> str:
        """Why a flow that was to download a Profile stops: its RSP Server is an SM-DS."""
        where = str(address or "the RSP Server").strip() or "the RSP Server"
        if answer.by_eim:
            return (f"the eIM answered for {where} as for an SM-DS (an Event Retrieval, SGP.32 v1.3 §3.9.2.2); "
                    "no Profile was downloaded")
        if len(answer.events) == 0:
            return f"{where} answered as an SM-DS with no Event Record for this eUICC; no Profile was downloaded"
        records = ", ".join(f"EventID {event_id!r} at {server}" for event_id, server in answer.events[:8])
        if len(answer.events) > 8:
            records += f" and {len(answer.events) - 8} more"
        return (f"{where} answered as an SM-DS with {len(answer.events)} Event Record(s) ({records}); "
                "no Profile was downloaded")

    @staticmethod
    def _event_retrieval_answer(authenticate_response: Any) -> Optional[EventRetrievalAnswer]:
        """What AuthenticateClient answered when the server was an SM-DS, else None.

        ES11.AuthenticateClient answers eventEntries where ES9+ answers
        smdpSigned2 (SGP.22 v3.1 §5.8.2); over ESipa the eIM answers
        authenticateClientOkDSEsipa (SGP.32 v1.3 §6.3.2.2). An answer that
        carries smdpSigned2 is a download's whatever else it holds. An Event
        Record without an EventID or an RSP Server address is left out.
        """
        if getattr(authenticate_response, "event_retrieval_by_eim", False) is True:
            trigger = b""
            text = getattr(authenticate_response, "profile_download_trigger", None)
            if isinstance(text, str) and len(text.strip()) > 0:
                try:
                    trigger = base64.b64decode(text.strip(), validate=True)
                except (ValueError, binascii.Error):
                    trigger = b""
            return EventRetrievalAnswer(by_eim=True, trigger=trigger)
        entries = getattr(authenticate_response, "event_entries", None)
        if isinstance(entries, list) is False:
            return None
        signed2 = getattr(authenticate_response, "smdp_signed2", "")
        if isinstance(signed2, str) and len(signed2.strip()) > 0:
            return None
        events = []
        for entry in entries:
            if isinstance(entry, dict) is False:
                continue
            event_id = str(entry.get("eventId") or "").strip()
            address = str(entry.get("rspServerAddress") or "").strip()
            if len(event_id) > 0 and len(address) > 0:
                events.append((event_id, address))
        return EventRetrievalAnswer(events=tuple(events))

    @staticmethod
    def _provider_certificate_payload_supported(certificate_bytes: bytes) -> bool:
        raw_value = bytes(certificate_bytes or b"")
        if len(raw_value) == 0:
            return False
        try:
            if decode_certificate(raw_value) is not None:
                return True
        except Exception:
            pass
        try:
            crypto_x509.load_der_x509_certificate(raw_value)
            return True
        except Exception:
            pass
        try:
            crypto_x509.load_pem_x509_certificate(raw_value)
            return True
        except Exception:
            return False

    def _phase_get_bound_profile_package(self, smdp_address: str) -> bool:
        print("\n[*] Phase: Get Bound Profile Package")
        self.state.bpp_b64 = ""
        self.state.bpp_bytes = b""
        if self.profile_provider is None:
            print("[*] No provider configured, skipping BPP retrieval.")
            return False

        request = GetBoundProfilePackageRequest(
            transaction_id=self._encode_transaction_id(self.state.transaction_id),
            prepare_download_response=self.state.prepare_download_response_b64,
            smdp_address=smdp_address,
        )
        try:
            response = self.profile_provider.get_bound_profile_package(request)
        except NotImplementedError:
            print("[*] Provider getBoundProfilePackage not implemented yet.")
            return False
        except Exception as error:
            self._reject_download_after_bound_profile_package_error(error)
            raise RuntimeError(f"Provider getBoundProfilePackage failed: {error}") from error

        self.state.bpp_b64 = response.bound_profile_package
        self.state.bpp_bytes = self._decode_string_payload(response.bound_profile_package)
        if len(self.state.bpp_bytes) == 0:
            # Nothing the IPA can install came back, as when the connection is lost after the headers
            # of an answer whose length is its end: rejected as a lost answer is.
            self._cancel_rsp_session(self.CANCEL_SESSION_REASON_TIMEOUT,
                                     "GetBoundProfilePackage brought no Bound Profile Package")
            raise RuntimeError("Provider getBoundProfilePackage brought no Bound Profile Package.")

        structure_summary = self._summarize_bound_profile_package(self.state.bpp_bytes)
        print(f"[+] Bound Profile Package was received ({len(self.state.bpp_bytes)} bytes).")
        if len(structure_summary) > 0:
            print(f"[*] BPP structure: {structure_summary}")
        return True

    def _parse_prepare_download_response(self, data: bytes) -> None:
        if len(data) < 3 or data[:2] != b"\xBF\x21":
            return

        try:
            decoded = decode_prepare_download_response(data)
        except Exception:
            decoded = None

        if isinstance(decoded, tuple) and len(decoded) == 2:
            choice_name, choice_value = decoded
            if choice_name == "downloadResponseError":
                self._keep_download_error_response(data)
                error_detail = self._extract_error_details_from_decoded(choice_value)
                if len(error_detail) > 0:
                    raise PermissionError(f"PrepareDownload refused by card. {error_detail}")
                raise PermissionError("PrepareDownload refused by card (decoded error response)")
            return

        choice_kind, choice_payload = self._extract_choice_payload(data)
        if choice_kind == "error":
            self._keep_download_error_response(data)
            error_detail = self._decode_prepare_download_error_constructed(choice_payload)
            if len(error_detail) > 0:
                raise PermissionError(f"PrepareDownload refused by card. {error_detail}")
            raise PermissionError("PrepareDownload refused by card (error response)")

    def _decode_prepare_download_error_constructed(self, payload: bytes) -> str:
        details = self._collect_small_integer_tlvs(payload)
        if len(details) == 0:
            return "PrepareDownloadResponseError (constructed) received."
        return "PrepareDownloadResponseError (constructed) " + ", ".join(details)

    def _phase_install_package(self, progress_bar: Any = None) -> bool:
        """
        Install the bound profile package segment-by-segment.

        When ``progress_bar`` is supplied (an active
        :class:`yggdrasim_common.progress.ProgressSession`), the caller's
        total is expanded to cover every per-segment store-data round
        plus the trailing notification sync so the footer keeps moving
        during the install rather than sitting at 100 % for minutes.
        """
        print("\n[*] Phase: Install Package")
        self.state.load_bpp_response = b""
        self.state.load_bpp_aid = b""
        self.state.load_bpp_sima_response = b""
        if len(self.state.bpp_bytes) == 0:
            print("[*] No Bound Profile Package available for installation.")
            return False

        structure_summary = self._summarize_bound_profile_package(self.state.bpp_bytes)
        if len(structure_summary) > 0:
            print(f"[*] Loading BPP: {structure_summary}")
        if self._bpp_install_uses_section_framing():
            print("[*] BPP install framing: section-headered with streamed protected bodies.")
        else:
            print("[*] BPP install framing: legacy flattened member mode.")

        segments = self._segment_bound_profile_package(self.state.bpp_bytes)
        segment_count = len(segments)
        print(f"[*] Segmented BPP into {segment_count} ES10b payload(s).")
        self._inspect_install_bootstrap(segments)
        self._progress_expand_for_install(progress_bar, segment_count)

        last_response = b""
        for index, segment in enumerate(segments, start=1):
            self._progress_advance(
                progress_bar,
                f"install segment {index}/{segment_count}",
            )
            segment_tag = self._tag_hex(segment)
            print(f"[*] Load segment {index}/{segment_count}: tag={segment_tag} len={len(segment)}")
            last_response = self._send_personalization_store_data(
                segment,
                f"DOWNLOAD: LoadBoundProfilePackage [{index}/{segment_count}]",
            )
            if self._is_terminal_profile_installation_result(last_response):
                print("[*] LoadBoundProfilePackage returned terminal ProfileInstallationResult; stopping further segments.")
                self._progress_coast_remaining_segments(
                    progress_bar,
                    skipped_count=segment_count - index,
                )
                break

        self._progress_advance(progress_bar, "sync notifications")
        if len(last_response) == 0:
            # SGP.22 v3.1 §2.5.6 (p.51): the PIR follows the last BPP TLV, and the eUICC keeps
            # it until the LPA deletes it, so an empty answer is looked up on the card before
            # the install counts as failed.
            print(
                "[*] LoadBoundProfilePackage ended with empty response data; "
                "looking for this session's ProfileInstallationResult among the pending notifications."
            )
            last_response = self._recover_profile_installation_result()
        self.state.load_bpp_response = last_response
        if len(last_response) == 0:
            self._sync_pending_notifications()
            raise RuntimeError("LoadBoundProfilePackage ended without a ProfileInstallationResult.")

        print(f"[+] LoadBoundProfilePackage Response: {last_response.hex()[:60]}...")
        self._handle_profile_load_result(last_response)
        if not self._immediate_enable_due(last_response):
            self._sync_pending_notifications(last_response)
        elif getattr(self, "_indirect_download_active", False):
            # SGP.32 v1.2 §3.2.3.2 steps 20 to 23: ImmediateEnable follows the installation, and the
            # Notification handling, ESipa.HandleNotification of the result included, follows it.
            self._request_immediate_enable()
            self._sync_pending_notifications(last_response)
        else:
            # §3.2.3.1 steps 14 and 15: after ES9+.HandleNotification of the result.
            self._sync_pending_notifications(last_response, after_result_sent=self._request_immediate_enable)
        if self._is_failed_profile_installation_result(last_response):
            failure_summary = self._summarize_profile_installation_result(last_response)
            if len(failure_summary) == 0:
                failure_summary = "ProfileInstallationResult reported failure."
            raise RuntimeError(f"LoadBoundProfilePackage failed: {failure_summary}")
        return True

    @staticmethod
    def _progress_expand_for_install(progress_bar: Any, segment_count: int) -> None:
        """
        Grow the progress total so the install phase can advance once
        per segment plus one final "sync notifications" step. The
        caller enters this phase having already advanced through its
        pre-install slots; we top the total up to
        ``completed + segment_count + 1`` so the per-segment loop plus
        the trailing notify sync lands at exactly 100 %.
        """
        if progress_bar is None:
            return
        try:
            completed_so_far = int(getattr(progress_bar, "completed", 0) or 0)
        except Exception:
            completed_so_far = 0
        normalized_segment_count = max(0, int(segment_count))
        new_total = completed_so_far + normalized_segment_count + 1
        try:
            progress_bar.set_total(new_total)
        except Exception:
            pass

    @staticmethod
    def _progress_advance(progress_bar: Any, label: str) -> None:
        if progress_bar is None:
            return
        try:
            progress_bar.advance(label)
        except Exception:
            pass

    @staticmethod
    def _progress_coast_remaining_segments(
        progress_bar: Any, skipped_count: int,
    ) -> None:
        """
        When a terminal ProfileInstallationResult short-circuits the
        loop, fast-forward the bar over the segments we will not be
        sending so the final advance still lands at 100 %.
        """
        if progress_bar is None:
            return
        if skipped_count <= 0:
            return
        try:
            progress_bar.advance("install short-circuit", count=int(skipped_count))
        except Exception:
            pass

    def _cancel_after_esipa_authenticate_client_error(self, error: Exception) -> None:
        """Close the RSP session an ESipa.AuthenticateClient error leaves open on the eUICC.

        SGP.32 v1.2 §3.2.3.2 step 15 and §3.2.3.3: the eIM's pprNotAllowed is
        cancelled with that reason and sent on as ESipa.CancelSession; any
        other error, an answer that never came included, with undefinedReason,
        whose eUICC answer the IPAd ignores (step 3).
        """
        if str(getattr(error, "name", "") or "") == "pprNotAllowed":
            self._cancel_rsp_session(self.CANCEL_SESSION_REASON_PPR_NOT_ALLOWED,
                                     "ESipa.AuthenticateClient answered pprNotAllowed",
                                     transaction_id=self.state.transaction_id)
            return
        self._cancel_rsp_session(self.CANCEL_SESSION_REASON_UNDEFINED, f"ESipa.AuthenticateClient failed ({error})",
                                 transaction_id=self.state.transaction_id)

    def _reject_download_after_bound_profile_package_error(self, error: Exception) -> None:
        """Close the RSP session a failed GetBoundProfilePackage leaves open on the eUICC.

        The eIM's metadataMismatch is cancelled with that reason (SGP.32 v1.2
        §3.2.3.3). A call that brought no answer the IPA can read, the
        connection lost on the way among them, runs the Download Rejection of
        SGP.22 v2.7 §3.1.3.1 with reason timeout: neither specification names
        a reason for a lost answer, and timeout is the one that keeps the
        order 'Released' for another attempt. An error the server answered has
        ended its session there, and is left as it was.
        """
        if str(getattr(error, "name", "") or "") == "metadataMismatch":
            self._cancel_rsp_session(self.CANCEL_SESSION_REASON_METADATA_MISMATCH,
                                     "ESipa.GetBoundProfilePackage answered metadataMismatch")
            return
        if self._server_answered_error(error):
            return
        self._cancel_rsp_session(self.CANCEL_SESSION_REASON_TIMEOUT,
                                 f"GetBoundProfilePackage brought no usable answer ({error})")

    @staticmethod
    def _server_answered_error(error: BaseException) -> bool:
        """Whether *error* is an error the SM-DP+ or the eIM answered, not a call that brought no answer."""
        if getattr(error, "code", None) is not None:
            return True  # an ESipa error answer (esipa_download.EsipaDownloadError)
        return isinstance(getattr(error, "status", None), str) and hasattr(error, "subject_code")

    def _cancel_rsp_session(self, reason: int, why: str, *, transaction_id: bytes = b"") -> bool:
        """ES10b.CancelSession on the eUICC and, but for undefinedReason, CancelSession at the server.

        SGP.22 v2.7 §3.1.3.1 steps 1-4 (ES9+, a direct download) and SGP.32
        v1.2 §3.2.3.3 steps 1-4 (ESipa, an indirect one; the profile provider
        is the eIM's then). Nothing here raises: the error that led to the
        cancellation is the one the flow reports. True once the eUICC answered.
        """
        print(f"[*] Cancel session: {why}; ES10b.CancelSession reason={reason}.")
        try:
            response = self._send_cancel_session_request(reason, transaction_id=transaction_id)
        except Exception as cancel_error:
            print(f"[*] Cancel session: ES10b.CancelSession failed ({cancel_error}).")
            return False
        if reason == self.CANCEL_SESSION_REASON_UNDEFINED:
            print("[*] Cancel session: undefinedReason, the eUICC's answer goes no further (SGP.32 v1.2 §3.2.3.3 step 3).")
            return True
        if len(response) == 0:
            print("[*] Cancel session: the eUICC answered no payload; nothing to send on.")
            return True
        if self.profile_provider is None:
            print("[*] Cancel session: no profile provider configured; nothing sent on.")
            return True
        where = "ESipa" if getattr(self, "_indirect_download_active", False) else "ES9+"
        try:
            answer = self.profile_provider.cancel_session(CancelSessionRequest(
                transaction_id=self._encode_transaction_id(transaction_id or self.state.transaction_id),
                cancel_session_response=self._b64encode(response),
            ))
            print(f"[+] Cancel session: {where}.CancelSession sent; answer: {self._summarize_es9_response(answer)}")
        except Exception as cancel_error:
            print(f"[*] Cancel session: {where}.CancelSession failed ({cancel_error}).")
        return True

    def _attempt_install_failure_cleanup(self, install_error: Exception) -> None:
        # An error while the Bound Profile Package is installed is rejected with 'Load BPP execution
        # error' on both routes: SGP.22 v2.7 §3.1.3.3 for a direct download, SGP.32 v1.2 §3.2.3.3
        # for an indirect one. The SM-DP+ then puts the order in Error (SGP.22 v2.7 §3.1.3.1 step 6).
        reason = self.CANCEL_SESSION_REASON_LOAD_BPP_EXECUTION_ERROR
        print(f"[*] Install failure cleanup: attempting cancelSession ({install_error}).")
        try:
            print(f"[*] Install failure cleanup: cancelSession reason={reason}.")
            cancel_response = self._send_cancel_session_request(reason=reason)
        except Exception as error:
            print(f"[*] Install failure cleanup: ES10b cancelSession failed ({error}).")
            return

        if len(cancel_response) == 0:
            print("[*] Install failure cleanup: cancelSession returned no response payload.")
            return

        # On the indirect route the provider is the eIM: the call is ESipa.CancelSession.
        server_call = "ESipa.CancelSession" if getattr(self, "_indirect_download_active", False) else "ES9+ cancelSession"
        if self.profile_provider is None:
            print(f"[*] Install failure cleanup: no profile provider configured, skipping {server_call}.")
            return

        try:
            request = CancelSessionRequest(
                transaction_id=self._encode_transaction_id(self.state.transaction_id),
                cancel_session_response=self._b64encode(cancel_response),
            )
            es9_response = self.profile_provider.cancel_session(request)
            print(f"[+] Install failure cleanup: {server_call} sent.")
            print(f"[*] Install failure cleanup: {server_call} response: {self._summarize_es9_response(es9_response)}")
            self._sync_pending_notifications()
        except Exception as error:
            print(f"[*] Install failure cleanup: {server_call} failed ({error}).")

    def _send_cancel_session_request(self, reason: int, transaction_id: bytes = b"") -> bytes:
        payload = self._build_cancel_session_request_payload(reason, transaction_id=transaction_id)
        response = self._send_es10b_store_data(
            payload,
            "DOWNLOAD: CancelSession",
            allow_stk_retry=True,
        )
        self._note_cancel_session_for_download_result(payload, response, reason)
        return response

    def _keep_download_error_response(self, response: bytes) -> None:
        """Keep the first ES10b error response of this download for a profileDownloadError.

        SGP.32 v1.2 §2.11.2.3: the errorResponse, when present, is the error
        response of an ES10b function (or of an ES9+ function in the ASN.1
        binding) the IPA met during the Profile download. It goes as the
        eUICC sent it, so the eIM reads it by its own tag.
        """
        if len(getattr(self, "_download_error_response", b"") or b"") == 0:
            self._download_error_response = bytes(response or b"")

    def _note_cancel_session_for_download_result(self, request: bytes, response: bytes, reason: int) -> None:
        """What an ES10b.CancelSession leaves for the errorResponse of the download's result.

        A cancelSessionResponseError is an ES10b error response. SGP.32 v1.3
        §2.11.2.3 adds the CancelSessionRequest of an explicit IPA
        cancellation (endUserRejection excepted), which v1.2 does not allow:
        it is kept only when the eUICC declares SGP.32 v1.3 or later.
        """
        if self._cancel_session_response_is_error(response):
            self._keep_download_error_response(response)
            return
        if reason == self.CANCEL_SESSION_REASON_END_USER_REJECTION:
            return
        if self._euicc_declares_iot_version_at_least((1, 3)):
            self._keep_download_error_response(request)

    def _euicc_declares_iot_version_at_least(self, minimum: tuple[int, int]) -> bool:
        """Whether the EUICCInfo2 of this session's euiccSigned1 declares an SGP.32 version from *minimum* on.

        euiccSigned1 carries euiccInfo2 [34] (SGP.22 v2.7 §5.7.13), which
        names the SGP.32 versions in iotSpecificInfo (SGP.32 v1.2 §5.9.2).
        No euiccSigned1, or none declared, reads as below *minimum*.
        """
        from SCP03.logic.euicc_info2 import declared_iot_versions

        signed1 = bytes(getattr(self.state, "euicc_signed1", b"") or b"")
        try:
            outer, value, _raw, _offset = self._read_tlv(signed1, 0)
            if outer != b"\x30":
                return False
            offset = 0
            while offset < len(value):
                tag, _field, raw, offset = self._read_tlv(value, offset)
                if tag == b"\xBF\x22":
                    return any(version[:2] >= minimum for version in declared_iot_versions(raw))
        except (ValueError, IndexError):
            # It runs inside ES10b.CancelSession: an unreadable euiccSigned1 reads as no declaration.
            return False
        return False

    def _cancel_session_response_is_error(self, response: bytes) -> bool:
        """CancelSessionResponse 'BF41' answered with cancelSessionResponseError, the [1] INTEGER '81'.

        SGP.22 v2.7 §5.7.14; cancelSessionResponseOk is the [0] SEQUENCE 'A0'.
        """
        try:
            tag, value, _raw, _offset = self._read_tlv(bytes(response or b""), 0)
            if tag != b"\xBF\x41":
                return False
            choice, _choice_value, _choice_raw, _next = self._read_tlv(value, 0)
        except (ValueError, IndexError):
            return False
        return choice == b"\x81"

    def _build_cancel_session_request_payload(self, reason: int, transaction_id: bytes = b"") -> bytes:
        # A session cancelled before PrepareDownload names its own transactionId: the
        # PrepareDownload answer kept in the state may be an earlier download's.
        transaction_id = bytes(transaction_id or b"")
        if len(transaction_id) == 0:
            transaction_id = self._decode_prepare_download_response_ok(
                self._decode_string_payload(self.state.prepare_download_response_b64)
            ).get("transactionId", b"")
        if len(transaction_id) == 0:
            transaction_id = self.state.transaction_id
        if len(transaction_id) == 0:
            raise RuntimeError("Cannot cancel session without transactionId.")
        payload = encode_cancel_session_request(transaction_id=transaction_id, reason=reason)
        if len(payload) > 0:
            return payload
        return self._wrap_tlv(bytes.fromhex("BF41"), self._wrap_tlv(b"\x80", transaction_id) + self._wrap_tlv(b"\x81", bytes([reason & 0xFF])))

    def _summarize_es9_response(self, response: Any) -> str:
        if isinstance(response, dict) is False:
            if response is None:
                return "empty body"
            return str(response)

        if len(response) == 0:
            return "empty body"

        header = response.get("header")
        if isinstance(header, dict):
            execution = header.get("functionExecutionStatus")
            if isinstance(execution, dict):
                status = str(execution.get("status", "")).strip()
                status_code = execution.get("statusCodeData")
                fragments = []
                if len(status) > 0:
                    fragments.append(f"status={status}")
                if isinstance(status_code, dict):
                    subject_code = str(status_code.get("subjectCode", "")).strip()
                    reason_code = str(status_code.get("reasonCode", "")).strip()
                    message = str(status_code.get("message", "")).strip()
                    if len(subject_code) > 0:
                        fragments.append(f"subjectCode={subject_code}")
                    if len(reason_code) > 0:
                        fragments.append(f"reasonCode={reason_code}")
                    if len(message) > 0:
                        fragments.append(f"message={message}")
                if len(fragments) > 0:
                    return ", ".join(fragments)

        keys = sorted(str(key) for key in response.keys())
        return "keys=" + ",".join(keys)

    def _sync_pending_notifications(
        self,
        initial_response: bytes = b"",
        *,
        after_result_sent: Optional[Callable[[], None]] = None,
    ) -> None:
        # *after_result_sent* runs once, after the inline result went to its receiver and before
        # anything is removed from the card, also when the sync is held or has no provider:
        # SGP.32 v1.2 §3.2.3.1 steps 14 and 15 put ES10b.ImmediateEnable there, and §5.9.15 lets
        # no ES10 function but Notification retrieval come between it and the installation.
        pending_hook = [after_result_sent] if after_result_sent is not None else []

        def run_hook() -> None:
            while len(pending_hook) > 0:
                pending_hook.pop()()

        # The success bit is consumed by the console layer's post-command
        # auto-clear gate. Reset to None at entry so a caller without a
        # profile_provider does not inherit the previous command's
        # outcome.
        self._last_notification_sync_succeeded = None
        if self._notification_sync_held:
            # Nothing was read, so nothing counts as delivered: the outcome
            # stays None and no caller may clear the list on the strength of it.
            print("[*] Notification sync: left out (notifications=keep); pending Notifications stay on the eUICC.")
            run_hook()
            return
        if self.profile_provider is None:
            run_hook()
            return
        forward_failures = 0
        inline_notification, inline_seq_number = self._extract_inline_pending_notification(initial_response)
        if len(inline_notification) > 0:
            forwarded = self._forward_pending_notification(inline_notification, inline_seq_number, "inline")
            run_hook()
            if forwarded:
                self._remove_notification_from_list(inline_seq_number)
            else:
                forward_failures += 1
        run_hook()
        try:
            response = self._list_pending_notifications_with_context_recovery()
        except Exception as error:
            # SGP.22 §5.6.4: when listNotifications cannot complete, the
            # LPA does not know the queue contents. The post-command
            # auto-clear must not delete entries it never had a chance
            # to forward upstream, so flag the sync as failed and let
            # the console layer suppress the auto-clear pass.
            print(
                f"[*] Notification sync: listNotifications failed ({error}); "
                "leaving on-card notifications queued for the next attempt."
            )
            self._last_notification_sync_succeeded = False
            return

        notifications = self._extract_notification_metadata_entries(response)
        if len(notifications) == 0:
            print("[*] Notification sync: no queued notifications found.")
            # The inline notification path may still have left a failed
            # forward on-card; surface that to the auto-clear gate.
            self._last_notification_sync_succeeded = forward_failures == 0
            return

        print(f"[*] Notification sync: forwarding {len(notifications)} notification(s).")
        for notification in notifications:
            seq_number = notification.get("seqNumber")
            if isinstance(seq_number, int) is False:
                continue

            raw_pending_notification = self._retrieve_pending_notification(seq_number)
            if len(raw_pending_notification) == 0:
                forward_failures += 1
                continue
            if self._forward_pending_notification(raw_pending_notification, seq_number, "queued") is False:
                forward_failures += 1
                continue
            self._remove_notification_from_list(seq_number)
        # SGP.22 §5.6.4 again: the post-command auto-clear must NOT delete
        # notifications that did not make it to SM-DP+. A successful list
        # round-trip with N forward failures still leaves N entries on the
        # card, so the sync is only ``succeeded'' when every retrieved
        # notification was either ack'd by SM-DP+ or removed locally.
        if forward_failures > 0:
            print(
                f"[*] Notification sync: {forward_failures} notification(s) "
                "could not be forwarded to SM-DP+; leaving the unforwarded "
                "entries on-card for the next attempt."
            )
            self._last_notification_sync_succeeded = False
            return
        self._last_notification_sync_succeeded = True

    def _immediate_enable_due(self, installation_result: bytes) -> bool:
        """Whether to ask for ES10b.ImmediateEnable after this installation (SGP.32 v1.2 §3.2.3.1 step 15).

        Only in a download a profile download trigger started, on an SGP.32 eUICC therefore, after
        a successResult, and only when CtxParams1 went without a MatchingID: the Default SM-DP+ of
        SGP.22 v2.7 §3.1.3, and the one case in which the eUICC can have granted it (§5.9.6).
        """
        if not getattr(self, "_profile_download_trigger_flow", False):
            return False
        details = self._decode_profile_installation_result(installation_result)
        if details.get("finalResultTag") != b"\xA0":
            return False
        without_matching_id = getattr(self, "_ctx_params1_without_matching_id", False)
        if without_matching_id is None:
            print("[*] ImmediateEnable: not asked; whether CtxParams1 carried a MatchingID could not be read.")
            return False
        if not without_matching_id:
            # SGP.32 v1.2 §5.9.6: the eUICC grants immediate enabling only when CtxParams1
            # has no MatchingID, so asking would only be refused.
            print("[*] ImmediateEnable: not asked; CtxParams1 carried a MatchingID, which rules out the grant.")
            return False
        return True

    def _request_immediate_enable(self) -> None:
        """ES10b.ImmediateEnable with refreshFlag FALSE (SGP.32 v1.2 §5.9.15); never fails the download.

        The Profile is installed whatever the eUICC answers, so a refusal or a lost answer is
        reported as '[*]' and the flow goes on. refreshFlag is FALSE because this IPA is the
        Device: with it set the eUICC switches only once the Device answers its REFRESH or the
        eUICC is reset. With FALSE the eUICC selects the MF on the basic logical channel, so
        ISD-R is selected there again when ES10 runs on that channel.
        """
        try:
            response = self._send_es10b_store_data(
                immediate_enable.build_request(refresh=False),
                "DOWNLOAD: ImmediateEnable",
            )
            result = immediate_enable.read_result(response)
        except Exception as error:
            print(f"[*] ImmediateEnable: no result read ({error}); the downloaded Profile stays disabled.")
            return
        if result != immediate_enable.RESULT_OK:
            print(f"[*] ImmediateEnable: {immediate_enable.describe(result)}; the downloaded Profile stays disabled.")
            return
        print("[+] ImmediateEnable: ok(0); the eUICC enabled the downloaded Profile.")
        self.note_state_change(5)
        if int(self._es10b_logical_channel or 0) <= 0:
            try:
                self._select_isd_r("DOWNLOAD: SELECT ISD-R after ImmediateEnable")
            except Exception as error:
                print(f"[*] ImmediateEnable: SELECT ISD-R on the basic channel failed ({error}).")

    def run_device_function(self, function: str, *, refresh: bool = False, report: bool = True) -> Any:
        """Run a device-side ES10b function as the IoT Device's IPA, then tell the eIM.

        ProfileRollback 'BF58' (SGP.32 v1.2 §5.9.16), ExecuteFallbackMechanism 'BF5D'
        (§5.9.20) and ReturnFromFallback 'BF5E' (§5.9.21) change the Enabled Profile without an
        eIM Package, so the eIM learns of it from the IPA alone: a successful rollback returns a
        new eUICC Package Result, which goes to the eIM in a new eIM Package Result (§3.3.2);
        a fallback or a return is reported by the next GetEimPackage with notifyStateChange and
        stateChangeCause fallback (§6.3.2.6). After an ok the card is reset: this IPA sends no
        TERMINAL PROFILE, so a card that holds to that sends no REFRESH, and a reset completes
        the change whatever the refreshFlag was. ``report`` runs that eIM Package Retrieval at once.
        """
        from SCP11.eim_local.engine import codec

        tags = {
            "rollback": codec.TAG_PROFILE_ROLLBACK,
            "fallback": codec.TAG_EXECUTE_FALLBACK,
            "return": codec.TAG_RETURN_FROM_FALLBACK,
        }
        key = str(function).strip().lower()
        if key not in tags:
            raise ValueError(f"unknown device function {function!r}: rollback, fallback or return")
        tag = tags[key]
        name = codec.DEVICE_FUNCTIONS[tag][0]
        self._phase_connect()
        response = self._send_es10b_store_data(
            codec.build_device_request(tag, refresh=refresh),
            f"DEVICE: {name}",
        )
        result = codec.decode_device_response(tag, response)
        if not result.ok:
            print(f"[-] {name}: {result.describe()}; no Profile state changed.")
            return result
        print(f"[+] {name}: {result.describe()}.")
        self._reset_after_device_function(name)
        package_result = result.euicc_package_result
        if tag == codec.TAG_PROFILE_ROLLBACK and len(package_result) == 0:
            print(
                "[!] Warning: ProfileRollback answered ok without the eUICC Package Result "
                "SGP.32 v1.2 §5.9.16 requires; looking for it among the eUICC's results."
            )
            package_result = self._stored_rollback_package_result()
        if tag == codec.TAG_PROFILE_ROLLBACK and len(package_result) > 0:
            self._provide_rollback_package_result(package_result)
        elif tag == codec.TAG_PROFILE_ROLLBACK:
            # StateChangeCause has no rollback value: the eUICC Package Result is how a
            # rollback reaches the eIM, so without one the change is reported as undefined.
            print("[*] ProfileRollback: no rollback result on the eUICC; reporting the change with stateChangeCause undefined.")
            self.note_state_change(127)
        else:
            self.note_state_change(1)
        if report and getattr(self, "_pending_state_change", None) is not None:
            self.run_eim_poll()
        else:
            # The change left Notifications for the Profiles' SM-DP+; the poll above ends in the
            # same sync, which a rollback result sent on its own or report=no would skip.
            self._sync_pending_notifications()
        return result

    def _reset_after_device_function(self, name: str) -> None:
        reset = getattr(self.apdu_channel, "reset", None)
        if callable(reset) is False:
            print(f"[*] {name}: this card channel has no reset; the change completes at the card's next reset.")
            return
        try:
            reset()
            self._phase_connect_complete = False
            self._es10b_logical_channel = 0
            self._phase_connect()
        except Exception as error:
            print(f"[!] {name}: no new card session after the reset: {error}")
            return
        print(f"[*] {name}: card reset; new card session.")

    def _stored_rollback_package_result(self) -> bytes:
        """The newest eUICC Package Result on the eUICC that carries a rollbackResult, else b"".

        RetrieveNotificationsList with searchCriteria euiccPackageResults (SGP.32 v1.2 §5.9.11);
        the rollback result is the EuiccResultData rollbackResult '8C' (§2.11.2.1).
        """
        from SCP11.eim_local.engine import codec

        try:
            response = self._send_es10b_store_data(
                codec.build_retrieve_package_results_request(),
                "DEVICE: RetrieveNotificationsList (eUICC Package Results)",
            )
            stored = codec.decode_package_result_list(response)
        except (RuntimeError, ValueError) as error:
            print(f"[*] ProfileRollback: the eUICC Package Results could not be read ({error}).")
            return b""
        best: tuple[int, bytes] | None = None
        for raw in stored:
            try:
                decoded = codec.decode_euicc_package_result(raw)
            except codec.CodecError:
                continue
            if not any(item.tag == "8C" for item in decoded.items):
                continue
            sequence = decoded.seq_number if decoded.seq_number is not None else -1
            if best is None or sequence > best[0]:
                best = (sequence, raw)
        print(f"[*] ProfileRollback: {len(stored)} eUICC Package Result(s) on the eUICC, "
              f"{'one' if best else 'none'} with a rollback result.")
        return best[1] if best else b""

    def _provide_rollback_package_result(self, package_result: bytes) -> None:
        """Send a rollback's eUICC Package Result to the eIM that ordered the enable (SGP.32 v1.2 §3.3.2)."""
        from SCP11.eim_local.engine import codec

        try:
            eim_id = codec.decode_euicc_package_result(package_result).eim_id
        except codec.CodecError as error:
            print(f"[!] ProfileRollback: the eUICC Package Result does not decode ({error}); left on the eUICC.")
            return
        indices = self._resolve_eim_poll_entry_indices(None)
        eim_ids = self._eim_ids_for_entry_indices(indices)
        matches = [index for index in indices if eim_ids.get(index, "") == eim_id]
        if len(matches) == 0 and len(indices) == 1:
            matches = list(indices)
        if len(matches) == 0:
            print(f"[!] ProfileRollback: no eIM entry with eimId {eim_id}; the result stays on the eUICC.")
            return
        index = matches[0]
        request = self._build_eim_poll_request(matching_id="", entry_index=index, expected_eim_id=eim_ids.get(index, ""))
        provide_request = copy.deepcopy(request)
        provide_request.euicc_package_result = ""
        provide_request.raw_body = self._build_provide_eim_package_result_tlv(
            package_result, eid=request.eid, request=request
        )
        print(f"[*] ProfileRollback: sending the new eUICC Package Result to eIM {eim_id}.")
        self._provide_eim_package_result(provide_request)

    def _extract_inline_pending_notification(self, raw_response: bytes) -> tuple:
        if len(raw_response) == 0:
            return b"", None
        try:
            root_tag, _, _, _ = self._read_tlv(raw_response, 0)
        except Exception:
            return b"", None
        if root_tag != bytes.fromhex("BF37"):
            return b"", None
        bf2f_raw = self._find_first_tlv_in_value(raw_response, bytes.fromhex("BF2F"))
        if len(bf2f_raw) == 0:
            return b"", None
        seq_number = self._extract_notification_sequence_from_metadata(bf2f_raw)
        return raw_response, seq_number

    def _forward_pending_notification(self, raw_pending_notification: bytes, seq_number: Optional[int], source: str) -> bool:
        try:
            details = self._decode_pending_notification_details(raw_pending_notification)
            notification_address = self._extract_notification_address_for_forwarding(details)
            request = HandleNotificationRequest(
                pending_notification=self._b64encode(raw_pending_notification),
                smdp_address=notification_address,
            )
            self._announce_handle_notification_target(notification_address, source, seq_number)
            es9_response = self.profile_provider.handle_notification(request)
            seq_fragment = ""
            if isinstance(seq_number, int):
                seq_fragment = f" seq={seq_number}"
            detail_fragment = self._format_notification_details(details)
            if len(detail_fragment) > 0:
                detail_fragment = f" ({detail_fragment})"
            print(
                f"[*] Notification sync: forwarded {source} notification{seq_fragment}{detail_fragment}. "
                f"ES9 response: {self._summarize_es9_response(es9_response)}"
            )
            return True
        except Exception as error:
            seq_fragment = ""
            if isinstance(seq_number, int):
                seq_fragment = f" seq={seq_number}"
            print(f"[*] Notification sync: handleNotification failed for {source} notification{seq_fragment} ({error}).")
            return False

    def _extract_notification_address_for_forwarding(self, details: dict) -> str:
        """Pick the SM-DP+ FQDN that minted the notification.

        SGP.22 §5.6.4 -- NotificationMetadata.notificationAddress (BF2F
        tag 0C, UTF8String) names the destination ES9+ endpoint per
        notification. Falls back to "" when absent so the ES9 client
        keeps using its configured base URL (legacy behaviour).
        """
        if not isinstance(details, dict):
            return ""
        candidate = details.get("notificationAddress")
        if isinstance(candidate, bytes):
            raw_candidate = bytes(candidate)
            try:
                candidate = raw_candidate.decode("utf-8")
            except UnicodeDecodeError as error:
                # A notificationAddress that is not valid UTF-8 is not an
                # FQDN to forward to; keep the bytes for the operator and
                # fall back to the configured base URL.
                details["notificationAddressRawHex"] = raw_candidate.hex().upper()
                record_notification_parse_error(
                    details,
                    f"notificationAddress is not valid UTF-8: {error}",
                )
                return ""
        if not isinstance(candidate, str):
            return ""
        return candidate.strip()

    def _announce_handle_notification_target(
        self,
        notification_address: str,
        source: str,
        seq_number: Optional[int],
    ) -> None:
        seq_fragment = ""
        if isinstance(seq_number, int):
            seq_fragment = f" seq={seq_number}"
        if len(notification_address) > 0:
            print(
                f"[*] Notification sync: routing {source} notification{seq_fragment} "
                f"to SM-DP+ {notification_address} (per SGP.22 §5.6.4 notificationAddress)."
            )
        else:
            print(
                f"[*] Notification sync: routing {source} notification{seq_fragment} "
                f"to configured ES9 base URL (no notificationAddress in metadata)."
            )

    def _handle_profile_load_result(self, raw_response: bytes) -> None:
        details = self._decode_profile_installation_result(raw_response)
        if len(details) == 0:
            return
        aid = details.get("aid")
        if isinstance(aid, bytes):
            self.state.load_bpp_aid = aid
        sima_response = details.get("simaResponse")
        if isinstance(sima_response, bytes):
            self.state.load_bpp_sima_response = sima_response
        fragments = []
        transaction_id = details.get("transactionId")
        if isinstance(transaction_id, bytes) and len(transaction_id) > 0:
            fragments.append(f"transactionId={transaction_id.hex().upper()}")
        aid_bytes = details.get("aid")
        if isinstance(aid_bytes, bytes) and len(aid_bytes) > 0:
            fragments.append(f"aid={aid_bytes.hex().upper()}")
        sima_bytes = details.get("simaResponse")
        if isinstance(sima_bytes, bytes) and len(sima_bytes) > 0:
            fragments.append(f"simaResponse={self._format_sima_response(sima_bytes)}")
        result_code = details.get("resultCode")
        if isinstance(result_code, int):
            fragments.append(f"resultCode={result_code}")
        result_detail = details.get("resultDetail")
        if isinstance(result_detail, int):
            fragments.append(f"resultDetail={result_detail}")
        error_reason_name = details.get("errorReasonName")
        if isinstance(error_reason_name, str) and len(error_reason_name) > 0:
            fragments.append(f"errorReason={error_reason_name}({details.get('errorReason')})")
        result_meaning = self._describe_profile_installation_result_code(
            result_code,
            result_detail,
            details.get("finalResultTag"),
        )
        if len(result_meaning) > 0:
            fragments.append(f"meaning={result_meaning}")
        smdp_oid = details.get("smdpOid")
        if isinstance(smdp_oid, str) and len(smdp_oid) > 0:
            fragments.append(f"smdpOid={smdp_oid}")
        print("[*] LoadBoundProfilePackage decoded result: " + ", ".join(fragments))

    def _remove_notification_from_list(self, seq_number: Optional[int]) -> Optional[int]:
        """ES10b.RemoveNotificationFromList (SGP.22 v3.1 §5.7.11); the deleteNotificationStatus, else None."""
        if isinstance(seq_number, int) is False:
            return None
        try:
            payload = encode_notification_sent_request(seq_number)
            if len(payload) == 0:
                seq_bytes = self._encode_notification_sequence(seq_number)
                payload = self._wrap_tlv(bytes.fromhex("BF30"), self._wrap_tlv(b"\x80", seq_bytes))
            response = self._send_es10b_store_data(
                payload,
                f"DOWNLOAD: RemoveNotificationFromList [{seq_number}]",
                allow_stk_retry=True,
            )
        except Exception as error:
            print(f"[*] Notification sync: removeNotificationFromList failed for seq={seq_number} ({error}).")
            return None
        status = self._decode_notification_sent_status(response)
        if status is None:
            answer = "no data"
            if isinstance(response, (bytes, bytearray)) and len(response) > 0:
                answer = bytes(response).hex().upper()
            print(
                f"[*] Notification sync: removeNotificationFromList for seq={seq_number} "
                f"answered without a deleteNotificationStatus ({answer})."
            )
            return None
        status_text = describe_sgp22_notification_sent_result(status)
        if status == 0:
            print(f"[*] Notification sync: removed seq={seq_number} from the eUICC ({status_text}).")
        elif status == 1:
            print(f"[*] Notification sync: seq={seq_number} was already gone from the eUICC ({status_text}).")
        else:
            print(f"[*] Notification sync: removeNotificationFromList failed for seq={seq_number} ({status_text}).")
        return status

    def _decode_notification_sent_status(self, response: Any) -> Optional[int]:
        """deleteNotificationStatus of a NotificationSentResponse (SGP.22 v3.1 §5.7.11), else None."""
        if isinstance(response, (bytes, bytearray)) is False:
            return None
        try:
            root_tag, root_value, _, _ = self._read_tlv(bytes(response), 0)
            if root_tag != bytes.fromhex("BF30"):
                return None
            field_tag, field_value, _, _ = self._read_tlv(root_value, 0)
        except ValueError:
            return None
        if field_tag != b"\x80" or len(field_value) == 0:
            return None
        return int.from_bytes(field_value, "big", signed=True)

    def _extract_notification_sequence_from_metadata(self, raw_metadata: bytes) -> Optional[int]:
        try:
            root_tag, root_value, _, _ = self._read_tlv(raw_metadata, 0)
        except Exception:
            return None
        if root_tag != bytes.fromhex("BF2F"):
            return None
        offset = 0
        while offset < len(root_value):
            try:
                field_tag, field_value, _, next_offset = self._read_tlv(root_value, offset)
            except Exception:
                return None
            if field_tag == b"\x80" and len(field_value) > 0:
                return int.from_bytes(field_value, "big", signed=False)
            offset = next_offset
        return None

    def _find_first_tlv_in_value(self, value: bytes, target_tag: bytes) -> bytes:
        offset = 0
        while offset < len(value):
            try:
                tag_bytes, child_value, raw_tlv, next_offset = self._read_tlv(value, offset)
            except Exception:
                return b""
            if tag_bytes == target_tag:
                return raw_tlv
            if self._is_constructed_tag(tag_bytes):
                nested = self._find_first_tlv_in_value(child_value, target_tag)
                if len(nested) > 0:
                    return nested
            offset = next_offset
        return b""

    def _decode_profile_installation_result(self, raw_response: bytes) -> dict:
        """Decode a BF37 ProfileInstallationResult (SGP.22 v3.1 section 2.5.6).

        ``profileInstallationResultData [39]`` (BF27) and ``euiccSignPIR`` (5F37)
        are siblings under BF37; the data carries transactionId 80, the
        NotificationMetadata BF2F, the SM-DP+ OID 06 and finalResult A2.
        """
        if len(raw_response) == 0:
            return {}
        try:
            root_tag, root_value, _, _ = self._read_tlv(raw_response, 0)
        except Exception:
            return {}
        if root_tag != bytes.fromhex("BF37"):
            return {}
        details = {
            "transactionId": b"",
            "seqNumber": None,
            "profileManagementOperation": None,
            "notificationAddress": "",
            "iccid": "",
            "smdpOid": "",
            "aid": b"",
            "simaResponse": b"",
            "euiccSignPIR": b"",
            "finalResultTag": b"",
            "resultCode": None,
            "resultDetail": None,
            "bppCommandId": None,
            "bppCommandIdName": "",
            "errorReason": None,
            "errorReasonName": "",
        }
        data_seen = False
        offset = 0
        while offset < len(root_value):
            try:
                member_tag, member_value, _, next_offset = self._read_tlv(root_value, offset)
            except Exception:
                break
            if member_tag == bytes.fromhex("BF27"):
                data_seen = True
                self._decode_profile_installation_result_data(member_value, details)
            elif member_tag == bytes.fromhex("5F37"):
                details["euiccSignPIR"] = member_value
            offset = next_offset
        if data_seen is False:
            return {}
        return details

    def _decode_profile_installation_result_data(self, inner_value: bytes, details: dict) -> None:
        offset = 0
        while offset < len(inner_value):
            try:
                field_tag, field_value, _, next_offset = self._read_tlv(inner_value, offset)
            except Exception:
                break
            if field_tag == b"\x80":
                details["transactionId"] = field_value
            elif field_tag == bytes.fromhex("BF2F"):
                metadata = self._decode_notification_metadata_fields(field_value)
                details.update(metadata)
            elif field_tag == b"\x06":
                details["smdpOid"] = self._decode_oid(field_value)
            elif field_tag == b"\xA2":
                self._decode_profile_installation_final_result(field_value, details)
            offset = next_offset

    def _decode_profile_installation_final_result(self, value: bytes, details: dict) -> None:
        """Decode finalResult [2] CHOICE { successResult [0], errorResult [1] }.

        SuccessResult carries aid [APPLICATION 15] and ppiResponse (tags 4F and
        04). ErrorResult has no textual tags, so automatic tagging gives
        bppCommandId 80, errorReason 81 and ppiResponse 82 (SGP.22 v3.1 section
        2.5.6); resultCode / resultDetail keep mirroring the two integers.
        """
        offset = 0
        while offset < len(value):
            try:
                result_tag, result_value, _, next_offset = self._read_tlv(value, offset)
            except Exception:
                return
            if result_tag in [b"\xA0", b"\xA1"]:
                details["finalResultTag"] = result_tag
                inner_offset = 0
                while inner_offset < len(result_value):
                    try:
                        field_tag, field_value, _, inner_next_offset = self._read_tlv(result_value, inner_offset)
                    except Exception:
                        return
                    if result_tag == b"\xA1" and field_tag == b"\x80":
                        code = int.from_bytes(field_value, "big", signed=False)
                        details["bppCommandId"] = code
                        details["bppCommandIdName"] = SGP22_BPP_COMMAND_ID.get(code, "")
                        details["resultCode"] = code
                    elif result_tag == b"\xA1" and field_tag == b"\x81":
                        reason = int.from_bytes(field_value, "big", signed=False)
                        details["errorReason"] = reason
                        details["errorReasonName"] = SGP22_PROFILE_INSTALLATION_RESULT_REASON.get(reason, "")
                        details["resultDetail"] = reason
                    elif result_tag == b"\xA1" and field_tag == b"\x82":
                        details["simaResponse"] = field_value
                    elif result_tag == b"\xA0" and field_tag == b"\x4F":
                        details["aid"] = field_value
                    elif result_tag == b"\xA0" and field_tag == b"\x04":
                        details["simaResponse"] = field_value
                    inner_offset = inner_next_offset
            offset = next_offset

    def _decode_notification_metadata_fields(self, value: bytes) -> dict:
        details = {
            "seqNumber": None,
            "profileManagementOperation": None,
            "profileManagementOperationName": "",
            "notificationParseError": "",
            "notificationAddress": "",
            "notificationAddressRawHex": "",
            "iccid": "",
        }
        offset = 0
        operation_seen = False
        while offset < len(value):
            try:
                field_tag, field_value, _, next_offset = self._read_tlv(value, offset)
            except Exception as error:
                record_notification_parse_error(
                    details,
                    f"Malformed NotificationMetadata TLV at offset {offset}: {error}",
                )
                return details
            if field_tag == b"\x80":
                details["seqNumber"] = int.from_bytes(field_value, "big", signed=False)
            elif field_tag == b"\x81":
                if operation_seen:
                    details["profileManagementOperation"] = None
                    details["profileManagementOperationName"] = ""
                    record_notification_parse_error(
                        details,
                        "NotificationMetadata contains duplicate "
                        "profileManagementOperation fields",
                    )
                else:
                    operation_seen = True
                    try:
                        operation_code, operation_name = (
                            decode_notification_operation_contents(field_value)
                        )
                    except ValueError as error:
                        record_notification_parse_error(details, error)
                    else:
                        details["profileManagementOperation"] = operation_code
                        details["profileManagementOperationName"] = operation_name
            elif field_tag == b"\x0C":
                try:
                    details["notificationAddress"] = field_value.decode("utf-8")
                except UnicodeDecodeError as error:
                    details["notificationAddress"] = ""
                    details["notificationAddressRawHex"] = (
                        field_value.hex().upper()
                    )
                    record_notification_parse_error(
                        details,
                        f"notificationAddress is not valid UTF-8: {error}",
                    )
            elif field_tag == b"\x5A":
                details["iccid"] = self._decode_iccid_digits(field_value)
            offset = next_offset
        return details

    def _decode_pending_notification_details(self, raw_pending_notification: bytes) -> dict:
        inline_details = self._decode_profile_installation_result(raw_pending_notification)
        if len(inline_details) > 0:
            inline_details["choice"] = "profileInstallationResult"
            return inline_details
        details = {}
        try:
            decoded = decode_pending_notification(raw_pending_notification)
        except Exception:
            return details
        self._collect_notification_details(decoded, details)
        return details

    def _collect_notification_details(self, node: Any, details: dict) -> None:
        if isinstance(node, tuple) and len(node) == 2 and isinstance(node[0], str):
            choice_name, choice_value = node
            details.setdefault("choice", choice_name)
            self._collect_notification_details(choice_value, details)
            return
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "transactionId" and isinstance(value, bytes):
                    details.setdefault("transactionId", value)
                elif key == "seqNumber" and isinstance(value, int):
                    details.setdefault("seqNumber", value)
                elif key == "profileManagementOperation":
                    try:
                        operation_code, operation_name = (
                            decode_notification_operation_decoded(value)
                        )
                    except ValueError as error:
                        record_notification_parse_error(details, error)
                    else:
                        details.setdefault(
                            "profileManagementOperation", operation_code
                        )
                        details.setdefault(
                            "profileManagementOperationName", operation_name
                        )
                elif key == "notificationAddress":
                    if isinstance(value, str):
                        details.setdefault("notificationAddress", value)
                    elif isinstance(value, bytes):
                        try:
                            decoded_address = value.decode("utf-8")
                        except UnicodeDecodeError as error:
                            details.setdefault(
                                "notificationAddressRawHex",
                                value.hex().upper(),
                            )
                            record_notification_parse_error(
                                details,
                                f"notificationAddress is not valid UTF-8: {error}",
                            )
                        else:
                            details.setdefault(
                                "notificationAddress", decoded_address
                            )
                elif key == "iccid":
                    if isinstance(value, bytes):
                        details.setdefault("iccid", self._decode_iccid_digits(value))
                    elif isinstance(value, str):
                        details.setdefault("iccid", value)
                elif key == "smdpOid":
                    if isinstance(value, str):
                        details.setdefault("smdpOid", value)
                    elif isinstance(value, bytes):
                        details.setdefault("smdpOid", self._decode_oid(value))
                elif key == "aid" and isinstance(value, bytes):
                    details.setdefault("aid", value)
                elif key == "simaResponse" and isinstance(value, bytes):
                    details.setdefault("simaResponse", value)
                elif key in ["euiccSignPIR", "euiccNotificationSignature"] and isinstance(value, bytes):
                    details.setdefault("euiccSignPIR", value)
                else:
                    self._collect_notification_details(value, details)
            return
        if isinstance(node, list):
            for item in node:
                self._collect_notification_details(item, details)

    def _format_notification_details(self, details: dict) -> str:
        if len(details) == 0:
            return ""
        fragments = []
        for key in [
            "choice",
            "seqNumber",
            "notificationAddress",
            "notificationAddressRawHex",
            "iccid",
            "smdpOid",
        ]:
            value = details.get(key)
            if value is None:
                continue
            if isinstance(value, str) and len(value) == 0:
                continue
            fragments.append(f"{key}={value}")
        operation_code = details.get("profileManagementOperation")
        operation_name = details.get("profileManagementOperationName")
        if isinstance(operation_code, int):
            if isinstance(operation_name, str) and len(operation_name) > 0:
                fragments.append(
                    f"profileManagementOperation={operation_name}({operation_code})"
                )
            else:
                fragments.append(
                    f"profileManagementOperation={operation_code}"
                )
        parse_error = details.get("notificationParseError")
        if isinstance(parse_error, str) and len(parse_error) > 0:
            fragments.append(f"notificationParseError={parse_error}")
        result_code = details.get("resultCode")
        if isinstance(result_code, int):
            fragments.append(f"resultCode={result_code}")
        result_detail = details.get("resultDetail")
        if isinstance(result_detail, int):
            fragments.append(f"resultDetail={result_detail}")
        error_reason_name = details.get("errorReasonName")
        if isinstance(error_reason_name, str) and len(error_reason_name) > 0:
            fragments.append(f"errorReason={error_reason_name}({details.get('errorReason')})")
        result_meaning = self._describe_profile_installation_result_code(
            result_code,
            result_detail,
            details.get("finalResultTag"),
        )
        if len(result_meaning) > 0:
            fragments.append(f"meaning={result_meaning}")
        aid = details.get("aid")
        if isinstance(aid, bytes) and len(aid) > 0:
            fragments.append(f"aid={aid.hex().upper()}")
        sima_response = details.get("simaResponse")
        if isinstance(sima_response, bytes) and len(sima_response) > 0:
            fragments.append(f"simaResponse={self._format_sima_response(sima_response)}")
        return ", ".join(fragments)

    def _describe_profile_installation_result_code(
        self,
        result_code: Optional[int],
        result_detail: Optional[int],
        final_result_tag: Optional[bytes] = None,
    ) -> str:
        if final_result_tag == b"\xA0":
            return "card completed the final profile installation step"
        if isinstance(result_code, int) is False:
            return ""
        command_name = SGP22_BPP_COMMAND_ID.get(result_code, f"bppCommandId {result_code}")
        if result_detail == 8:
            return "card rejected the bound profile package content during installation"
        if result_detail == 9:
            return "card rejected the profile because its ICCID is already installed"
        if isinstance(result_detail, int):
            reason_name = SGP22_PROFILE_INSTALLATION_RESULT_REASON.get(result_detail, "")
            if len(reason_name) > 0:
                return f"card failed {command_name} with {reason_name}({result_detail})"
            return f"card failed {command_name} with errorReason {result_detail}"
        return f"card failed {command_name}"

    def _recover_profile_installation_result(self) -> bytes:
        """This RSP Session's PIR from the eUICC's pending notifications, or b"".

        SGP.22 v3.1 §2.5.6 (p.51): the eUICC keeps each Profile Installation Result until the
        LPA deletes it, and the LPA MAY retrieve it at any time. The one whose transactionId is
        this session's is the result of the BPP just loaded.
        """
        transaction_id = bytes(getattr(self.state, "transaction_id", b"") or b"")
        if len(transaction_id) == 0:
            return b""
        try:
            response = self._list_pending_notifications_with_context_recovery()
        except Exception as error:
            print(f"[*] Notification list unavailable ({error}); no ProfileInstallationResult recovered.")
            return b""
        for entry in self._extract_notification_metadata_entries(response):
            seq_number = entry.get("seqNumber")
            if isinstance(seq_number, int) is False:
                continue
            raw_pending_notification = self._retrieve_pending_notification(seq_number)
            details = self._decode_profile_installation_result(raw_pending_notification)
            if details.get("transactionId") == transaction_id:
                print(f"[*] Recovered this session's ProfileInstallationResult from notification seq={seq_number}.")
                return raw_pending_notification
        print("[*] No pending notification holds this session's ProfileInstallationResult.")
        return b""

    def _is_terminal_profile_installation_result(self, raw_response: bytes) -> bool:
        details = self._decode_profile_installation_result(raw_response)
        return len(details) > 0

    def _is_failed_profile_installation_result(self, raw_response: bytes) -> bool:
        details = self._decode_profile_installation_result(raw_response)
        if len(details) == 0:
            return False
        return details.get("finalResultTag") == b"\xA1"

    def _summarize_profile_installation_result(self, raw_response: bytes) -> str:
        details = self._decode_profile_installation_result(raw_response)
        if len(details) == 0:
            return ""
        fragments = []
        result_code = details.get("resultCode")
        if isinstance(result_code, int):
            fragments.append(f"resultCode={result_code}")
        result_detail = details.get("resultDetail")
        if isinstance(result_detail, int):
            fragments.append(f"resultDetail={result_detail}")
        error_reason_name = details.get("errorReasonName")
        if isinstance(error_reason_name, str) and len(error_reason_name) > 0:
            fragments.append(f"errorReason={error_reason_name}({details.get('errorReason')})")
        aid = details.get("aid")
        if isinstance(aid, bytes) and len(aid) > 0:
            fragments.append(f"aid={aid.hex().upper()}")
        sima_response = details.get("simaResponse")
        if isinstance(sima_response, bytes) and len(sima_response) > 0:
            fragments.append(f"simaResponse={self._format_sima_response(sima_response)}")
        return ", ".join(fragments)

    def _format_sima_response(self, sima_response: bytes) -> str:
        from SCP11.shared.sima_response import format_sima_response

        return format_sima_response(sima_response)

    def _translate_sima_response_tlv(self, data: bytes) -> str:
        return self._translate_sima_response_tlv_with_path(data, path=[])

    def _translate_sima_response_tlv_with_path(self, data: bytes, path: list) -> str:
        if len(data) == 0:
            return ""
        fragments = []
        offset = 0
        child_index = 0
        while offset < len(data):
            try:
                tag_bytes, value_bytes, _, next_offset = self._read_tlv(data, offset)
            except Exception:
                return ""
            tag_hex = tag_bytes.hex().upper()
            label = self._describe_sima_response_tag(tag_bytes, path, child_index)
            prefix = f"{tag_hex}(len={len(value_bytes)}"
            if len(label) > 0:
                prefix += f", {label}"
            prefix += ")"
            if self._is_constructed_tag(tag_bytes):
                nested = self._translate_sima_response_tlv_with_path(value_bytes, path + [tag_bytes])
                if len(nested) > 0:
                    fragments.append(prefix + "{" + nested + "}")
                else:
                    fragments.append(prefix)
            else:
                fragments.append(prefix + "=" + value_bytes.hex().upper())
            offset = next_offset
            child_index += 1
        return " -> ".join(fragments)

    def _describe_sima_response_tag(self, tag_bytes: bytes, path: list, child_index: int) -> str:
        if len(path) == 0 and tag_bytes == b"\x30":
            return "simaResponse"
        if path == [b"\x30"] and tag_bytes == b"\xA0":
            return "finalResult.successResult"
        if path == [b"\x30"] and tag_bytes == b"\xA1":
            return "finalResult.failureResult"
        if path in [[b"\x30", b"\xA0"], [b"\x30", b"\xA1"]] and tag_bytes == b"\x30":
            return "resultData"
        if path in [[b"\x30", b"\xA0", b"\x30"], [b"\x30", b"\xA1", b"\x30"]] and tag_bytes == b"\x80":
            return "resultCode"
        if path in [[b"\x30", b"\xA0", b"\x30"], [b"\x30", b"\xA1", b"\x30"]] and tag_bytes == b"\x81":
            return "resultDetail"
        if tag_bytes == b"\x30":
            return "SEQUENCE"
        if tag_bytes == b"\xA0":
            return "ctx[0]"
        if tag_bytes == b"\xA1":
            return "ctx[1]"
        if tag_bytes == b"\x80":
            return "ctx[0]"
        if tag_bytes == b"\x81":
            return "ctx[1]"
        return ""

    def _translate_tlv_bytes(self, data: bytes) -> str:
        if len(data) == 0:
            return ""
        fragments = []
        offset = 0
        while offset < len(data):
            try:
                tag_bytes, value_bytes, _, next_offset = self._read_tlv(data, offset)
            except Exception:
                return ""
            tag_hex = tag_bytes.hex().upper()
            label = self._describe_tlv_tag(tag_bytes)
            prefix = f"{tag_hex}(len={len(value_bytes)}"
            if len(label) > 0:
                prefix += f", {label}"
            prefix += ")"
            if self._is_constructed_tag(tag_bytes):
                nested = self._translate_tlv_bytes(value_bytes)
                if len(nested) > 0:
                    fragments.append(prefix + "{" + nested + "}")
                else:
                    fragments.append(prefix)
            else:
                fragments.append(prefix + "=" + value_bytes.hex().upper())
            offset = next_offset
        return " -> ".join(fragments)

    def _describe_tlv_tag(self, tag_bytes: bytes) -> str:
        if tag_bytes == b"\x30":
            return "SEQUENCE"
        if tag_bytes == b"\xA0":
            return "ctx[0]"
        if tag_bytes == b"\xA1":
            return "ctx[1]"
        if tag_bytes == b"\x80":
            return "ctx[0]"
        if tag_bytes == b"\x81":
            return "ctx[1]"
        return ""

    def _decode_sima_response_semantics(self, sima_response: bytes) -> str:
        from SCP11.shared.sima_response import decode_sima_response

        return str(decode_sima_response(sima_response).get("summary", ""))

    def _eid_bcd_string_to_bytes(self, digits: str) -> bytes:
        """Encode BCD digit string to bytes (two digits per byte, high nibble first)."""
        digits = "".join(c for c in digits if c.isdigit())
        if len(digits) % 2 != 0:
            digits = "0" + digits
        out = []
        for i in range(0, len(digits), 2):
            out.append((int(digits[i], 10) << 4) | int(digits[i + 1], 10))
        return bytes(out)

    def _build_get_eim_package_tlv(
        self,
        eid: str,
        euicc_challenge_bytes: bytes = b"",
        notify_state_change: bool = False,
        state_change_cause: Optional[int] = None,
        rplmn_bytes: bytes = b"",
    ) -> bytes:
        """Build GetEimPackage (BF4F) TLV with EID and optional state fields.

        euiccChallenge is intentionally omitted from eIM package exchange;
        GetEuiccChallenge belongs to SMDP+ authentication.
        """
        eid_bytes = self._eid_bcd_string_to_bytes(eid)
        if len(eid_bytes) != 16:
            return b""
        inner = self._wrap_tlv(b"\x5A", eid_bytes)
        if notify_state_change:
            inner += self._wrap_tlv(b"\x80", b"")
        if state_change_cause is not None and 0 <= state_change_cause <= 127:
            inner += self._wrap_tlv(b"\x81", bytes([state_change_cause]))
        if len(rplmn_bytes) > 0:
            inner += self._wrap_tlv(b"\x82", rplmn_bytes)
        return self._wrap_tlv(bytes.fromhex("BF4F"), inner)

    def _build_provide_eim_package_result_error_tlv(
        self,
        error_code: int = 127,
        eim_transaction_id: bytes = b"",
    ) -> bytes:
        """Build ProvideEimPackageResult (BF50) with eimPackageResultResponseError [0].

        SGP.32 v1.3 EimPackageResult: the alternative is an implicitly tagged
        SEQUENCE (``A0``) whose INTEGER keeps its universal tag, because the
        SEQUENCE's eimTransactionId [0] member is tagged explicitly.
        """
        if error_code < 0 or error_code > 127:
            error_code = 127
        return self._wrap_tlv(
            bytes.fromhex("BF50"),
            self._build_eim_package_result_response_error(error_code, eim_transaction_id),
        )

    def _is_eim_package_result_response_error(self, data: bytes) -> bool:
        """True for the eimPackageResultResponseError [0] alternative of EimPackageResult (SGP.32 v1.3 §6.3.2.7).

        The shape _build_eim_package_result_response_error writes:
        'A0' { [eimTransactionId '80'] eimPackageResultErrorCode '02' }.
        """
        try:
            root_tag, root_value, _, root_end = self._read_tlv(bytes(data), 0)
            if root_tag != b"\xA0" or root_end != len(data):
                return False
            field_tag, _, _, offset = self._read_tlv(root_value, 0)
            if field_tag == b"\x80":
                field_tag, _, _, offset = self._read_tlv(root_value, offset)
        except ValueError:
            return False
        return field_tag == b"\x02" and offset == len(root_value)

    def _build_eim_package_result_response_error(
        self,
        error_code: int,
        eim_transaction_id: bytes = b"",
    ) -> bytes:
        body = b""
        if len(eim_transaction_id) > 0:
            body += self._wrap_tlv(b"\x80", bytes(eim_transaction_id))
        body += bytes([0x02, 0x01, error_code & 0xFF])
        return self._wrap_tlv(b"\xA0", body)

    def _build_profile_download_trigger_result_error(
        self,
        eim_transaction_id: bytes = b"",
        error_reason: int = 127,
        error_response: bytes = b"",
    ) -> bytes:
        """Build ProfileDownloadTriggerResult (BF54) with profileDownloadError.
        SGP.32 v1.2 section 2.11.2.3.
        profileDownloadErrorReason: ecallActive(104), undefinedError(127).
        profileDownloadError is a bare SEQUENCE (0x30) within the CHOICE since
        profileInstallationResult already carries [55] and disables auto-tagging;
        for the same reason errorResponse keeps the OCTET STRING tag '04' behind
        the [0] of the reason (X.680 (02/2021) §25.3: one textually tagged
        component turns automatic tagging off for the whole component list)."""
        if error_reason < 0 or error_reason > 127:
            error_reason = 127
        reason_tlv = bytes([0x80, 0x01, error_reason & 0xFF])
        error_response = bytes(error_response or b"")
        if len(error_response) > 0:
            reason_tlv += self._wrap_tlv(b"\x04", error_response)
        download_error_seq = self._wrap_tlv(b"\x30", reason_tlv)
        body = b""
        if len(eim_transaction_id) > 0:
            body += self._wrap_tlv(b"\x82", eim_transaction_id)
        body += download_error_seq
        return self._wrap_tlv(bytes.fromhex("BF54"), body)

    def _build_profile_download_trigger_result_tlv(
        self,
        card_response: bytes,
        eim_transaction_id: bytes = b"",
    ) -> bytes:
        if len(card_response) == 0:
            return b""
        if card_response.startswith(bytes.fromhex("BF54")):
            return card_response
        body = b""
        if len(eim_transaction_id) > 0:
            body += self._wrap_tlv(b"\x82", eim_transaction_id)
        body += card_response
        return self._wrap_tlv(bytes.fromhex("BF54"), body)

    def _build_provide_eim_package_result_tlv(
        self,
        card_response: bytes,
        eid: str = "",
        request: Any = None,
        package_bytes: bytes = b"",
    ) -> bytes:
        """Build ProvideEimPackageResult (BF50) with an EimPackageResult CHOICE payload.

        ``package_bytes`` is the eIM package being answered; for one outside
        SGP.32 the relay's answer goes out as it is (see
        ``_answers_unrecognised_eim_package``).
        """
        if len(card_response) == 0:
            return b""
        body = b""
        eid_bytes = self._eid_bcd_string_to_bytes(eid)
        if len(eid_bytes) == 16:
            body += self._wrap_tlv(b"\x5A", eid_bytes)
        if (
            card_response.startswith(bytes.fromhex("BF51"))
            or card_response.startswith(bytes.fromhex("BF52"))
            or card_response.startswith(bytes.fromhex("BF54"))
        ):
            body += card_response
        elif self._answers_unrecognised_eim_package(card_response, package_bytes):
            body += card_response
        elif package_bytes.startswith(bytes.fromhex("BF54")) and self._is_eim_package_result_response_error(card_response):
            # SGP.32 v1.3 §3.2.3.1 steps 3 and 4: the invalidPackageFormat the IPA
            # returns for a trigger it cannot use. A trigger never reaches the
            # card, so this answer is the IPA's own.
            body += card_response
        else:
            print(
                "[!] Card response is not a valid SGP.32 EimPackageResult "
                "CHOICE; sending invalidPackageFormat(1) to eIM."
            )
            body += self._build_eim_package_result_response_error(1)
        return self._wrap_tlv(bytes.fromhex("BF50"), body)

    def _decode_bcd_digits(self, value: bytes) -> str:
        # Straight BCD; a nibble above 9 or padding is rendered as its hex
        # letter rather than turned into digits (TS 102 221 v18.4 13.2).
        return decode_bcd_digits(value, strict=False).rstrip("F")

    def _decode_iccid_digits(self, value: bytes) -> str:
        return decode_ef_iccid(value, strict=False)

    def _decode_oid(self, value: bytes) -> str:
        try:
            return decode_object_identifier(value)
        except ValueError:
            return ""

    def _extract_notification_metadata_entries(self, raw_response: bytes) -> list:
        entries = []
        if len(raw_response) == 0:
            return entries
        try:
            decoded = decode_list_notification_response(raw_response)
        except Exception:
            decoded = None
        if isinstance(decoded, tuple) is False or len(decoded) != 2:
            return entries
        choice_name, choice_value = decoded
        if choice_name != "notificationMetadataList":
            return entries
        if isinstance(choice_value, list) is False:
            return entries
        for entry in choice_value:
            if isinstance(entry, dict) is False:
                continue
            seq_number = entry.get("seqNumber")
            entries.append(
                {
                    "seqNumber": int(seq_number) if isinstance(seq_number, int) else None,
                    "metadata": entry,
                }
            )
        return entries

    def _retrieve_pending_notification(self, seq_number: int) -> bytes:
        payload = self._build_retrieve_notification_request_payload(seq_number)
        try:
            response = self._send_es10b_store_data(
                payload,
                f"DOWNLOAD: RetrieveNotification [{seq_number}]",
                allow_stk_retry=True,
            )
        except Exception as error:
            print(f"[*] Notification sync: retrieveNotification failed for seq={seq_number} ({error}).")
            return b""
        result_error = self._extract_retrieve_notifications_result_error(response)
        if isinstance(result_error, int):
            error_text = describe_sgp22_notifications_list_result_error(result_error)
            print(
                f"[*] Notification sync: retrieveNotification returned "
                f"notificationsListResultError={error_text} for seq={seq_number}; "
                "leaving the entry on-card for the next attempt."
            )
            return b""
        raw_pending_notification = self._extract_pending_notification_payload(response)
        if len(raw_pending_notification) == 0:
            print(f"[*] Notification sync: no decodable pending notification for seq={seq_number}.")
        return raw_pending_notification

    def _build_retrieve_notification_request_payload(
        self,
        seq_number: Optional[int] = None,
        profile_management_operation: bytes = b"",
    ) -> bytes:
        # SGP.32 §5.9.11: SGP32Definitions is an AUTOMATIC TAGS module and
        # ``searchCriteria`` is an untagged CHOICE, so the tag automatic
        # tagging assigns it is explicit -- the chosen alternative sits
        # inside an 'A0' wrapper rather than replacing it.
        if len(profile_management_operation) > 0:
            search_criteria = self._wrap_tlv(b"\x81", profile_management_operation)
            return self._wrap_tlv(bytes.fromhex("BF2B"), self._wrap_tlv(b"\xA0", search_criteria))
        if isinstance(seq_number, int) is False:
            return bytes.fromhex("BF2B00")
        seq_bytes = self._encode_notification_sequence(seq_number)
        search_criteria = self._wrap_tlv(b"\x80", seq_bytes)
        return self._wrap_tlv(bytes.fromhex("BF2B"), self._wrap_tlv(b"\xA0", search_criteria))

    def _build_retrieve_euicc_package_result_request_payload(self) -> bytes:
        """ES10b.RetrieveNotificationsList with searchCriteria euiccPackageResults [2] NULL.

        SGP.32 §5.9.11 offers no sequence-filtered variant for eUICC Package
        Results, so ``searchCriteriaEuiccPackageResult`` of the
        IpaEuiccDataRequest is applied by the IPA to the returned list.
        """
        return self._wrap_tlv(
            bytes.fromhex("BF2B"),
            self._wrap_tlv(b"\xA0", self._wrap_tlv(b"\x82", b"")),
        )

    def _extract_pending_notification_payload(self, raw_response: bytes) -> bytes:
        """Return the first PendingNotification of a RetrieveNotificationsListResponse.

        SGP.22 v3.1 section 5.7.10: notificationList [0] holds PendingNotification
        values, which are BF37 profileInstallationResult, 30 otherSignedNotification
        or A1 loadRpmPackageResultSigned; SGP.32 v1.3 adds the compact forms A0 and
        A1. The structure is read directly so a missing pySim changes nothing.
        """
        if len(raw_response) == 0:
            return b""
        try:
            root_tag, root_value, _, _ = self._read_tlv(raw_response, 0)
            if root_tag != bytes.fromhex("BF2B"):
                return b""
            choice_tag, choice_bytes, _, _ = self._read_tlv(root_value, 0)
            if choice_tag != b"\xA0" or len(choice_bytes) == 0:
                return b""
            pending_tag, _, pending_raw, _ = self._read_tlv(choice_bytes, 0)
        except Exception:
            return b""
        if pending_tag in [b"\x30", bytes.fromhex("BF37"), b"\xA0", b"\xA1"]:
            return pending_raw
        return b""

    def _extract_retrieve_notifications_result_error(self, raw_response: bytes) -> Optional[int]:
        if len(raw_response) == 0:
            return None
        try:
            decoded = decode_retrieve_notifications_list_response(raw_response)
        except Exception:
            decoded = None
        if isinstance(decoded, tuple) and len(decoded) == 2:
            choice_name, choice_value = decoded
            if choice_name == "notificationsListResultError" and isinstance(choice_value, int):
                return int(choice_value)
        try:
            root_tag, root_value, _, _ = self._read_tlv(raw_response, 0)
            if root_tag != bytes.fromhex("BF2B"):
                return None
            result_tag, result_value, _, _ = self._read_tlv(root_value, 0)
        except Exception:
            return None
        if result_tag != b"\x81" or len(result_value) == 0:
            return None
        return int.from_bytes(result_value, "big", signed=False)

    def _wrap_tlv(self, tag_bytes: bytes, value: bytes) -> bytes:
        return tag_bytes + self._encode_der_length(len(value)) + value

    def _encode_notification_sequence(self, seq_number: int) -> bytes:
        if seq_number < 0:
            raise ValueError("Notification seqNumber must be non-negative.")
        byte_length = max(1, (seq_number.bit_length() + 7) // 8)
        encoded = seq_number.to_bytes(byte_length, "big")
        if encoded[0] & 0x80:
            return b"\x00" + encoded
        return encoded

    def _encode_der_length(self, length: int) -> bytes:
        if length < 0x80:
            return bytes([length])
        if length <= 0xFF:
            return bytes([0x81, length])
        if length <= 0xFFFF:
            return bytes([0x82, (length >> 8) & 0xFF, length & 0xFF])
        raise ValueError("DER length exceeds supported two-octet long-form encoding.")

    def _is_constructed_tag(self, tag: Any) -> bool:
        if isinstance(tag, bytes):
            if len(tag) == 0:
                return False
            return (tag[0] & 0x20) != 0
        if isinstance(tag, int):
            byte_length = max(1, (tag.bit_length() + 7) // 8)
            first_octet = tag.to_bytes(byte_length, "big")[0]
            return (first_octet & 0x20) != 0
        return False

    def _bpp_install_uses_section_framing(self) -> bool:
        return bool(getattr(self.cfg, "BPP_INSTALL_USE_SECTION_FRAMING", True))

    def _segment_bound_profile_package(self, bpp_bytes: bytes) -> list:
        if len(bpp_bytes) == 0:
            raise ValueError("Bound Profile Package is empty.")

        root_tag, root_value, _, _ = self._read_tlv(bpp_bytes, 0)
        if root_tag != bytes.fromhex("BF36"):
            raise ValueError(f"Unexpected Bound Profile Package root tag: {root_tag.hex().upper()}")

        segments = []
        use_section_framing = self._bpp_install_uses_section_framing()
        child_offset = 0
        first_child = True
        while child_offset < len(root_value):
            child_tag, child_value, child_raw, next_offset = self._read_tlv(root_value, child_offset)
            if first_child and child_tag != bytes.fromhex("BF23"):
                raise ValueError(f"Expected BF23 as first Bound Profile Package child, got {child_tag.hex().upper()}")
            if child_tag == bytes.fromhex("BF23"):
                bootstrap_end = next_offset + (len(bpp_bytes) - len(root_value))
                segments.append(bpp_bytes[:bootstrap_end])
            elif child_tag in [b"\xA0", b"\xA1", b"\xA2", b"\xA3"]:
                if use_section_framing:
                    # An empty container still ships its header, matching the
                    # segmenter in SCP11/local_access/session.py byte for byte.
                    if child_tag == b"\xA0":
                        segments.append(child_raw)
                    else:
                        header = self._encode_tlv_header(child_tag, len(child_value))
                        members = self._extract_sequence_members(child_value) if len(child_value) > 0 else []
                        if child_tag == b"\xA2" and len(members) > 0:
                            # SGP.22 v3.1 section 2.5.5: the secondSequenceOf87
                            # header travels with its first '87' in one segment.
                            segments.append(header + members[0])
                            segments.extend(members[1:])
                        else:
                            segments.append(header)
                            segments.extend(members)
                elif len(child_value) > 0:
                    segments.extend(self._extract_sequence_members(child_value))
            else:
                raise ValueError(f"Unexpected Bound Profile Package child tag: {child_tag.hex().upper()}")
            child_offset = next_offset
            first_child = False

        if len(segments) == 0:
            raise ValueError("Bound Profile Package did not contain any loadable segments.")
        return segments

    def _reselect_isdr_for_install(self) -> None:
        select_apdu = b"\x00\xA4\x04\x00" + bytes([len(self.cfg.AID_ISD_R)]) + self.cfg.AID_ISD_R
        self.apdu_channel.send(select_apdu, "INSTALL: RE-SELECT ISD-R")

    def _inspect_install_bootstrap(self, segments: list) -> None:
        if len(segments) == 0:
            raise RuntimeError("LoadBoundProfilePackage segmentation produced no segments.")
        bf23_payload = self._extract_initialise_secure_channel_request(self.state.bpp_bytes)
        if len(bf23_payload) == 0:
            raise RuntimeError("Bound Profile Package does not contain a BF23 bootstrap.")

        bf23_info = self._decode_initialise_secure_channel_request(bf23_payload)
        pd_info = self._decode_prepare_download_response_ok(
            self._decode_string_payload(self.state.prepare_download_response_b64)
        )

        remote_op_id = bf23_info.get("remoteOpId")
        txid = bf23_info.get("transactionId", b"")
        crt = bf23_info.get("controlRefTemplate", {})
        smdp_otpk = bf23_info.get("smdpOtpk", b"")
        smdp_sign = bf23_info.get("smdpSign", b"")

        print(
            "[*] BF23 bootstrap: "
            f"remoteOpId={remote_op_id}, "
            f"transactionId={txid.hex().upper()}, "
            f"keyType={crt.get('keyType', b'').hex().upper()}, "
            f"keyLen={crt.get('keyLen', b'').hex().upper()}, "
            f"hostId={crt.get('hostId', b'').decode('utf-8', 'ignore')}, "
            f"smdpOtpkLen={len(smdp_otpk)}, "
            f"smdpSignLen={len(smdp_sign)}"
        )

        pd_txid = pd_info.get("transactionId", b"")
        euicc_otpk = pd_info.get("euiccOtpk", b"")
        if len(pd_txid) > 0 or len(euicc_otpk) > 0:
            print(
                "[*] PrepareDownload session: "
                f"transactionId={pd_txid.hex().upper()}, "
                f"euiccOtpkLen={len(euicc_otpk)}"
            )

        if remote_op_id != 1:
            raise RuntimeError(
                f"InitialiseSecureChannelRequest remoteOpId must be installBoundProfilePackage (1), got {remote_op_id}."
            )

        if len(pd_txid) > 0 and txid != pd_txid:
            raise RuntimeError(
                "InitialiseSecureChannelRequest transactionId does not match PrepareDownloadResponse euiccSigned2."
            )

        if len(self.state.transaction_id) > 0 and txid != self.state.transaction_id:
            print(
                "[*] Warning: BF23 transactionId differs from local session state: "
                f"{self.state.transaction_id.hex().upper()}"
            )

        key_type = crt.get("keyType", b"")
        key_len = crt.get("keyLen", b"")
        host_id = crt.get("hostId", b"")
        if key_type not in [b"\x88", b"\x89"]:
            raise RuntimeError(
                f"InitialiseSecureChannelRequest keyType must be 88 (AES-128) or 89 (SM4), got {key_type.hex().upper()}."
            )
        if key_len != b"\x10":
            raise RuntimeError(
                f"InitialiseSecureChannelRequest keyLen must be 10, got {key_len.hex().upper()}."
            )
        if len(host_id) == 0 or len(host_id) > 16:
            raise RuntimeError(
                f"InitialiseSecureChannelRequest hostId must be 1..16 bytes, got {len(host_id)}."
            )
        if len(smdp_otpk) == 0:
            raise RuntimeError("InitialiseSecureChannelRequest smdpOtpk is empty.")
        if len(smdp_sign) == 0:
            raise RuntimeError("InitialiseSecureChannelRequest smdpSign is empty.")

        if len(pd_info.get("euiccOtpk", b"")) > 0:
            self._verify_bf23_signature(bf23_info, pd_info)

    def _extract_initialise_secure_channel_request(self, bpp_bytes: bytes) -> bytes:
        if len(bpp_bytes) == 0:
            return b""
        try:
            root_tag, root_value, _, _ = self._read_tlv(bpp_bytes, 0)
        except Exception:
            return b""
        if root_tag != bytes.fromhex("BF36"):
            return b""
        offset = 0
        while offset < len(root_value):
            try:
                child_tag, _, child_raw, next_offset = self._read_tlv(root_value, offset)
            except Exception:
                return b""
            if child_tag == bytes.fromhex("BF23"):
                return child_raw
            offset = next_offset
        return b""

    def _decode_initialise_secure_channel_request(self, raw_tlv: bytes) -> dict:
        try:
            decoded = decode_initialise_secure_channel_request_pysim(raw_tlv)
        except Exception:
            decoded = None

        if isinstance(decoded, dict):
            control_ref_template = decoded.get("controlRefTemplate", {})
            key_type = bytes(control_ref_template.get("keyType", b""))
            key_len = bytes(control_ref_template.get("keyLen", b""))
            host_id = bytes(control_ref_template.get("hostId", b""))
            tag, value, _, _ = self._read_tlv(raw_tlv, 0)
            if tag != bytes.fromhex("BF23"):
                raise RuntimeError(f"Expected BF23 InitialiseSecureChannelRequest, got {tag.hex().upper()}.")
            result = {
                "remoteOpId": decoded.get("remoteOpId"),
                "transactionId": bytes(decoded.get("transactionId", b"")),
                "controlRefTemplate": {
                    "keyType": key_type,
                    "keyLen": key_len,
                    "hostId": host_id,
                },
                "smdpOtpk": bytes(decoded.get("smdpOtpk", b"")),
                "smdpSign": bytes(decoded.get("smdpSign", b"")),
                "remoteOpIdRaw": b"",
                "transactionIdRaw": b"",
                "controlRefTemplateRaw": b"",
                "smdpOtpkRaw": b"",
            }
            offset = 0
            while offset < len(value):
                field_tag, field_value, field_raw, next_offset = self._read_tlv(value, offset)
                if field_tag == b"\x82":
                    result["remoteOpIdRaw"] = field_raw
                elif field_tag == b"\x80":
                    result["transactionIdRaw"] = field_raw
                elif field_tag == b"\xA6":
                    result["controlRefTemplateRaw"] = field_raw
                elif field_tag == bytes.fromhex("5F49"):
                    result["smdpOtpkRaw"] = field_raw
                offset = next_offset
            return result

        tag, value, _, _ = self._read_tlv(raw_tlv, 0)
        if tag != bytes.fromhex("BF23"):
            raise RuntimeError(f"Expected BF23 InitialiseSecureChannelRequest, got {tag.hex().upper()}.")

        offset = 0
        result = {
            "remoteOpId": None,
            "transactionId": b"",
            "controlRefTemplate": {},
            "smdpOtpk": b"",
            "smdpSign": b"",
            "remoteOpIdRaw": b"",
            "transactionIdRaw": b"",
            "controlRefTemplateRaw": b"",
            "smdpOtpkRaw": b"",
        }
        while offset < len(value):
            field_tag, field_value, field_raw, next_offset = self._read_tlv(value, offset)
            if field_tag == b"\x82":
                result["remoteOpId"] = int.from_bytes(field_value, "big", signed=False)
                result["remoteOpIdRaw"] = field_raw
            elif field_tag == b"\x80":
                result["transactionId"] = field_value
                result["transactionIdRaw"] = field_raw
            elif field_tag == b"\xA6":
                result["controlRefTemplate"] = self._decode_control_ref_template(field_value)
                result["controlRefTemplateRaw"] = field_raw
            elif field_tag == bytes.fromhex("5F49"):
                result["smdpOtpk"] = field_value
                result["smdpOtpkRaw"] = field_raw
            elif field_tag == bytes.fromhex("5F37"):
                result["smdpSign"] = field_value
            offset = next_offset
        return result

    def _decode_control_ref_template(self, value: bytes) -> dict:
        result = {
            "keyType": b"",
            "keyLen": b"",
            "hostId": b"",
        }
        offset = 0
        while offset < len(value):
            field_tag, field_value, _, next_offset = self._read_tlv(value, offset)
            if field_tag == b"\x80":
                result["keyType"] = field_value
            elif field_tag == b"\x81":
                result["keyLen"] = field_value
            elif field_tag == b"\x84":
                result["hostId"] = field_value
            offset = next_offset
        return result

    def _decode_prepare_download_response_ok(self, raw_response: bytes) -> dict:
        try:
            decoded = decode_prepare_download_response(raw_response)
        except Exception:
            decoded = None

        if isinstance(decoded, tuple) and len(decoded) == 2:
            choice_name, choice_value = decoded
            if choice_name == "downloadResponseOk" and isinstance(choice_value, dict):
                euicc_signed2 = choice_value.get("euiccSigned2", {})
                if isinstance(euicc_signed2, dict):
                    euicc_signed2_raw = self._extract_euicc_signed2(raw_response)
                    result = {
                        "transactionId": bytes(euicc_signed2.get("transactionId", b"")),
                        "euiccOtpk": bytes(euicc_signed2.get("euiccOtpk", b"")),
                        "euiccOtpkRaw": b"",
                    }
                    if len(euicc_signed2_raw) > 0:
                        raw_value = euicc_signed2_raw
                        try:
                            signed2_tag, signed2_value, _, signed2_end = self._read_tlv(euicc_signed2_raw, 0)
                            if signed2_tag == b"\x30" and signed2_end == len(euicc_signed2_raw):
                                raw_value = signed2_value
                        except Exception:
                            raw_value = euicc_signed2_raw
                        inner_offset = 0
                        while inner_offset < len(raw_value):
                            field_tag, field_value, field_raw, next_offset = self._read_tlv(raw_value, inner_offset)
                            if field_tag == b"\x80" and len(result["transactionId"]) == 0:
                                result["transactionId"] = field_value
                            if field_tag == bytes.fromhex("5F49"):
                                result["euiccOtpkRaw"] = field_raw
                                if len(result["euiccOtpk"]) == 0:
                                    result["euiccOtpk"] = field_value
                            inner_offset = next_offset
                    return result

        result = {
            "transactionId": b"",
            "euiccOtpk": b"",
            "euiccOtpkRaw": b"",
        }
        if len(raw_response) == 0:
            return result

        root_tag, root_value, _, _ = self._read_tlv(raw_response, 0)
        if root_tag != bytes.fromhex("BF21"):
            return result

        choice_tag, choice_value, _, _ = self._read_tlv(root_value, 0)
        if choice_tag not in [b"\xA0", b"\x60"]:
            return result

        euicc_signed2_value = b""
        first_tag, first_value, _, first_end = self._read_tlv(choice_value, 0)
        if first_tag != b"\x30":
            return result

        nested_tag, nested_value, _, _ = self._read_tlv(first_value, 0)
        if nested_tag == b"\x30":
            euicc_signed2_value = nested_value
        elif first_end == len(choice_value):
            euicc_signed2_value = first_value
        else:
            euicc_signed2_value = first_value

        inner_offset = 0
        while inner_offset < len(euicc_signed2_value):
            field_tag, field_value, field_raw, next_offset = self._read_tlv(euicc_signed2_value, inner_offset)
            if field_tag == b"\x80":
                result["transactionId"] = field_value
            elif field_tag == bytes.fromhex("5F49"):
                result["euiccOtpk"] = field_value
                result["euiccOtpkRaw"] = field_raw
            inner_offset = next_offset

        return result

    def _extract_error_details_from_decoded(self, decoded_error: Any) -> str:
        if isinstance(decoded_error, dict) is False:
            return ""
        fragments = []
        transaction_id = decoded_error.get("transactionId")
        if isinstance(transaction_id, bytes) and len(transaction_id) > 0:
            fragments.append(f"transactionId={transaction_id.hex().upper()}")
        for key in ["authenticateErrorCode", "downloadErrorCode"]:
            value = decoded_error.get(key)
            if value is None:
                continue
            fragments.append(f"{key}={value}")
        return ", ".join(fragments)

    def _verify_bf23_signature(self, bf23_info: dict, pd_info: dict) -> bool:
        certificate_der = self._get_install_signature_certificate()
        if len(certificate_der) == 0:
            print("[!] BF23 signature NOT verified: no DPpb certificate available.")
            return False

        signed_parts = [
            bf23_info.get("remoteOpIdRaw", b""),
            bf23_info.get("transactionIdRaw", b""),
            bf23_info.get("controlRefTemplateRaw", b""),
            bf23_info.get("smdpOtpkRaw", b""),
            pd_info.get("euiccOtpkRaw", b""),
        ]
        signed_data = b"".join(signed_parts)
        raw_signature = bf23_info.get("smdpSign", b"")
        if len(raw_signature) != 64:
            print(f"[!] BF23 signature NOT verified: unexpected raw signature length {len(raw_signature)}.")
            return False

        r_value = int.from_bytes(raw_signature[:32], "big", signed=False)
        s_value = int.from_bytes(raw_signature[32:], "big", signed=False)
        der_signature = asym_utils.encode_dss_signature(r_value, s_value)
        certificate = crypto_x509.load_der_x509_certificate(certificate_der)
        public_key = certificate.public_key()

        try:
            public_key.verify(der_signature, signed_data, ec.ECDSA(hashes.SHA256()))
        except Exception as error:
            # A BPP whose smdpSign does not verify against the DPpb
            # certificate must not be relayed to the card.
            raise RuntimeError(
                "BF23 smdpSign verification failed against the DPpb certificate "
                f"({type(error).__name__}, signedDataLen={len(signed_data)})."
            ) from error

        print("[+] BF23 smdpSign verified against DPpb certificate.")
        return True

    def _get_install_signature_certificate(self) -> bytes:
        provider_certificate = bytes(getattr(self.state, "provider_smdp_certificate", b""))
        if len(provider_certificate) > 0:
            return provider_certificate

        cert_pb = self.cert_pb
        if cert_pb is None:
            return b""
        if isinstance(cert_pb, bytes):
            return cert_pb
        dump_method = getattr(cert_pb, "dump", None)
        if callable(dump_method):
            return dump_method()
        return b""

    def _extract_sequence_members(self, value: bytes) -> list:
        members = []
        offset = 0
        while offset < len(value):
            _, _, raw_tlv, next_offset = self._read_tlv(value, offset)
            members.append(raw_tlv)
            offset = next_offset
        return members

    def _encode_tlv_header(self, tag_bytes: bytes, value_length: int) -> bytes:
        return tag_bytes + self._encode_der_length(value_length)

    def _tag_hex(self, tlv_bytes: bytes) -> str:
        if len(tlv_bytes) == 0:
            return ""

        offset = 1
        if tlv_bytes[0] & 0x1F == 0x1F:
            while offset < len(tlv_bytes):
                current = tlv_bytes[offset]
                offset += 1
                if current & 0x80 == 0:
                    break
        return tlv_bytes[:offset].hex().upper()

    def _send_personalization_store_data(self, payload: bytes, log_name: str, chunk_size: int = 0xFF) -> bytes:
        total = len(payload)
        block = 0
        response = b""
        cla = self._current_es10b_store_data_cla()
        chunks = split_tlv_aware_chunks(payload, chunk_size)

        milestones_only = getattr(self.apdu_channel, "narrates_milestones_only", None)
        if (callable(milestones_only) and milestones_only() is True) is False:
            print_store_data_chunk_plan(
                log_name,
                payload,
                cla=cla,
                ins=0xE2,
                final_p1=0x91,
                p2_start=0,
                chunk_size=chunk_size,
                p2_wrap=True,
                chunks=chunks,
            )
        print(f"\n--- Transmitting {log_name} ({total} bytes) ---")
        for chunk_index, chunk in enumerate(chunks, start=1):
            is_last_chunk = chunk_index == len(chunks)
            p1 = 0x11
            if is_last_chunk:
                p1 = 0x91
            # SGP.22 v3.1 clause 5.7.2 Table 47: Le '00' on '11' and '91' alike.
            apdu = bytes([cla, 0xE2, p1, block & 0xFF, len(chunk)]) + chunk + b"\x00"
            print(f"  > Block {block:02X} (Len={len(chunk)}) P1={p1:02X}")
            response = self.apdu_channel.send(apdu, f"{log_name} [Block {block}]")
            block += 1

        self._settle_card_restart(log_name)
        return response

    def _summarize_bound_profile_package(self, bpp_bytes: bytes) -> str:
        if len(bpp_bytes) == 0:
            return ""

        try:
            root_tag, root_value, _, _ = self._read_tlv(bpp_bytes, 0)
        except ValueError:
            return "unparsed"

        root_hex = root_tag.hex().upper()
        if root_tag != bytes.fromhex("BF36"):
            return f"root={root_hex}"

        parts = [f"root={root_hex}"]
        child_offset = 0
        while child_offset < len(root_value):
            try:
                child_tag, child_value, _, next_offset = self._read_tlv(root_value, child_offset)
            except ValueError:
                parts.append("truncated")
                break

            child_hex = child_tag.hex().upper()
            if child_tag in [b"\xA0", b"\xA1", b"\xA2", b"\xA3"]:
                child_count = self._count_tlv_members(child_value)
                parts.append(f"{child_hex}x{child_count}")
            else:
                parts.append(child_hex)
            child_offset = next_offset

        return ", ".join(parts)

    def _count_tlv_members(self, value: bytes) -> int:
        count = 0
        offset = 0
        while offset < len(value):
            try:
                _, _, _, next_offset = self._read_tlv(value, offset)
            except ValueError:
                break
            count += 1
            offset = next_offset
        return count

    def _encode_transaction_id(self, transaction_id: bytes) -> str:
        provider_transaction_id = str(getattr(self.state, "provider_transaction_id", "")).strip()
        if len(provider_transaction_id) > 0:
            return provider_transaction_id
        if len(transaction_id) == 0:
            return ""
        return self._b64encode(transaction_id)

    def _decode_string_payload(self, value: str) -> bytes:
        """Decode a provider string field that is base64 (SGP.22 JSON binding) or hex.

        The two alphabets overlap, so a candidate is accepted when it parses
        as one complete BER TLV; failing that, hex wins for hex-only text,
        then base64, and anything else is taken as UTF-8.
        """
        text = str(value).strip()
        if len(text) == 0:
            return b""
        candidates: list[bytes] = []
        if self._is_hex(text):
            candidates.append(bytes.fromhex(text))
        try:
            candidates.append(base64.b64decode(text.encode("utf-8"), validate=True))
        except binascii.Error:
            pass
        for candidate in candidates:
            if self._is_complete_tlv(candidate):
                return candidate
        if len(candidates) > 0:
            return candidates[0]
        return text.encode("utf-8")

    @staticmethod
    def _is_complete_tlv(data: bytes) -> bool:
        try:
            _, _, _, end = read_ber_tlv(data, 0)
        except Exception:
            return False
        return end == len(data)

    def _decode_ci_pk_id_payload(self, value: str) -> bytes:
        raw_value = self._decode_string_payload(value)
        if len(raw_value) == 0:
            return b""

        try:
            tag, inner_value, _, end_offset = self._read_tlv(raw_value, 0)
        except Exception:
            return raw_value
        if tag == b"\x04" and end_offset == len(raw_value):
            return inner_value
        return raw_value

    def _b64encode(self, raw_value: bytes) -> str:
        if len(raw_value) == 0:
            return ""
        return base64.b64encode(raw_value).decode("utf-8")

    def _is_hex(self, value: str) -> bool:
        if len(value) % 2 != 0:
            return False
        try:
            bytes.fromhex(value)
        except ValueError:
            return False
        return True

    def _local_fallback_enabled(self) -> bool:
        # A failed relay step of an indirect download is the eIM's answer, not
        # a reason to fake the SM-DP+ locally.
        if getattr(self, "_indirect_download_active", False):
            return False
        if self.cfg.BACKEND_MODE == BACKEND_MODE_LOCAL_SGP26:
            return True
        return bool(getattr(self.cfg, "REMOTE_DP_ALLOW_LOCAL_FALLBACK", False))

    def _ensure_local_credentials_loaded(self) -> None:
        if self._local_credentials_loaded:
            return
        self.cert_auth, self.key_auth = CryptoEngine.load_credentials(
            self.cfg.CERT_PATH_AUTH,
            self.cfg.KEY_PATH_AUTH,
        )
        self.cert_pb, self.key_pb = CryptoEngine.load_credentials(
            self.cfg.CERT_PATH_PB,
            self.cfg.KEY_PATH_PB,
        )
        self._local_credentials_loaded = True
