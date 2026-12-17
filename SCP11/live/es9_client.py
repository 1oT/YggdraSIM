# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
"""SCP11-live ES9+ client: HTTP/JSON transport targeting a live SM-DP+ server (live-reader variant)."""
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

import base64
import hmac
import io
import http.client
import json
import os
import socket
import ssl
import time
import urllib.error
import urllib.request
from urllib.parse import urlparse

from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID
from yggdrasim_common.process_debug import (
    debug_print,
    suppress_noisy_crypto_warnings,
)
from yggdrasim_common.runtime_paths import (
    bundle_path as runtime_bundle_path,
    ensure_workspace_dir,
    runtime_path,
)
from yggdrasim_common.terminal_output import status_print as print
from SCP11.shared.gsma_error_codes import describe_sgp32_eim_package_error
from SCP11.shared.tls_helpers import (
    PinnedTlsMismatchError,
    create_insecure_context,
    create_introspection_context,
    pinning_required,
)

try:
    from .models import (
        AuthenticateClientRequest,
        AuthenticateClientResponse,
        CancelSessionRequest,
        EIM_TRANSPORT_MODE_ESIPA,
        EIM_TRANSPORT_MODE_ESIPA_JSON,
        EIM_TRANSPORT_MODE_REST_RESOURCE,
        EimPollRequest,
        EimPollResponse,
        GetBoundProfilePackageRequest,
        GetBoundProfilePackageResponse,
        HandleNotificationRequest,
        InitiateAuthenticationRequest,
        InitiateAuthenticationResponse,
    )
except ImportError:
    from models import (
        AuthenticateClientRequest,
        AuthenticateClientResponse,
        CancelSessionRequest,
        EIM_TRANSPORT_MODE_ESIPA,
        EIM_TRANSPORT_MODE_ESIPA_JSON,
        EIM_TRANSPORT_MODE_REST_RESOURCE,
        EimPollRequest,
        EimPollResponse,
        GetBoundProfilePackageRequest,
        GetBoundProfilePackageResponse,
        HandleNotificationRequest,
        InitiateAuthenticationRequest,
        InitiateAuthenticationResponse,
    )
try:
    from .pysim_support import verify_certificate_against_ca_bundle
except ImportError:
    try:
        from pysim_support import verify_certificate_against_ca_bundle
    except ImportError:
        verify_certificate_against_ca_bundle = None



def local_eim_service_route(name: str) -> str:
    """URL of the running Local eIM service when *name* is its eIM FQDN or SM-DP+ address, else ''.

    The service (``SCP11.eim_local.engine.server``) records its loopback URL
    and the names it answers for; any other name resolves as before.
    """
    try:
        from SCP11.eim_local.engine.server import local_route
    except ImportError:
        return ""
    try:
        return local_route(name)
    except (OSError, ValueError):
        return ""


class Es9StatusError(IOError):
    """A function execution status other than success, with its statusCodeData (SGP.22 v2.7 §6.5.1.4).

    An IOError as before, so every caller that caught the failure still does;
    the codes let a relay answer the matching ESipa error (SGP.32 v1.3
    §5.14.1-§5.14.3) instead of reading the message.
    """

    def __init__(self, message: str, *, endpoint: str, status: str, subject_code: str = "", reason_code: str = "",
                 detail: str = "") -> None:
        super().__init__(message)
        self.endpoint = endpoint
        self.status = status
        self.subject_code = subject_code
        self.reason_code = reason_code
        self.detail = detail


class _ManagedHttpResponse:
    def __init__(self, connection, response):
        self._connection = connection
        self._response = response

    @property
    def status(self):
        return getattr(self._response, "status", None)

    def read(self) -> bytes:
        return self._response.read()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        try:
            close_response = getattr(self._response, "close", None)
            if callable(close_response):
                close_response()
        finally:
            close_connection = getattr(self._connection, "close", None)
            if callable(close_connection):
                close_connection()
        return False


# SGP.22 v3.1 section 6.5.1.4: the User-Agent product of an LPA in the Device;
# SGP.32 v1.3 section 6.1: the product of an IPA in the Device.
ES9_USER_AGENT = "gsma-rsp-lpad"
ESIPA_USER_AGENT = "gsma-rsp-ipad"


class Es9LikeClient:
    """Typed ES9-like HTTP client boundary used by SCP11 orchestration."""

    def __init__(
        self,
        base_url: str,
        timeout_seconds: int = 15,
        verify_tls: bool = True,
        ca_bundle_path: str = "",
        eim_base_url: str = "",
        eim_timeout_seconds: int | None = None,
        eim_transport_mode: str = EIM_TRANSPORT_MODE_ESIPA,
        eim_http_path: str = "/gsma/rsp2/asn1",
        eim_http_protocol: str = "gsma/rsp/v1.3.0",
        eim_rest_create_path: str = "/edr/create",
        eim_rest_lookup_path_template: str = "/edr/lookup/{resource_id}",
    ):
        self._base_url = base_url.rstrip("/")
        self._timeout_seconds = timeout_seconds
        if isinstance(eim_timeout_seconds, int) and eim_timeout_seconds > 0:
            self._eim_timeout_seconds = eim_timeout_seconds
        else:
            self._eim_timeout_seconds = timeout_seconds
        self._verify_tls = verify_tls
        self._ca_bundle_path = ca_bundle_path.strip()
        # Learnt CA bundles and the host lookup are run data: they go to the
        # client's Workspace folder. In a source checkout the runtime root is
        # the checkout, and SCP11/live there holds the sources. A lookup and
        # bundles learnt in SCP11/live under the runtime root before are still
        # read (_legacy_module_dir) and never written.
        self._module_dir = ensure_workspace_dir("SCP11", "live")
        self._legacy_module_dir = runtime_path("SCP11", "live")
        self._workspace_root = runtime_path()
        self._es9_ca_lookup_path = os.path.join(self._module_dir, "es9_ca_lookup.json")
        self._dynamic_ca_lookup = self._load_es9_ca_lookup()
        self._eim_base_url = eim_base_url.strip()
        self._eim_transport_mode = eim_transport_mode.strip()
        self._eim_tls_public_key_pinning_enabled = True
        self._eim_http_path = eim_http_path.strip()
        self._eim_http_protocol = eim_http_protocol.strip()
        self._eim_rest_create_path = eim_rest_create_path.strip()
        self._eim_rest_lookup_path_template = eim_rest_lookup_path_template.strip()
        # HTTP status of the last JSON answer read: a caller that has to tell the 204 of a
        # Notification function (SGP.22 v3.1 §6.3) from another answer below 400 reads it.
        self.last_http_status: int | None = None

    def get_base_url(self) -> str:
        return self._base_url

    def set_base_url(self, base_url: str) -> None:
        normalized = base_url.strip().rstrip("/")
        if len(normalized) == 0:
            raise ValueError("ES9 base URL cannot be empty")
        self._base_url = normalized

    def get_verify_tls(self) -> bool:
        return self._verify_tls

    def set_verify_tls(self, enabled: bool) -> None:
        self._verify_tls = bool(enabled)

    def get_eim_tls_public_key_pinning_enabled(self) -> bool:
        return bool(self._eim_tls_public_key_pinning_enabled)

    def set_eim_tls_public_key_pinning_enabled(self, enabled: bool) -> None:
        self._eim_tls_public_key_pinning_enabled = bool(enabled)

    def get_ca_bundle_path(self) -> str:
        return self._ca_bundle_path

    def set_ca_bundle_path(self, path: str) -> None:
        """Override the CA bundle path used for server-certificate validation on ES9+ TLS connections."""
        normalized = path.strip()
        if len(normalized) == 0:
            self._ca_bundle_path = ""
            return
        if os.path.exists(normalized) is False:
            raise ValueError(f"ES9 CA bundle does not exist: {normalized}")
        self._ca_bundle_path = normalized

    def resolve_provider_certificate_validation_bundle(
        self,
        certificate_der: bytes,
        trust_hint_ci_pkid: str = "",
    ) -> str:
        """Return the CA bundle path to use when validating the SM-DP+ server certificate."""
        if verify_certificate_against_ca_bundle is None:
            return ""
        if len(certificate_der) == 0:
            return ""
        endpoint = self._base_url
        preferred_bundle = self._preferred_ca_bundle_for_endpoint(endpoint, trust_hint_ci_pkid)
        if len(preferred_bundle) > 0:
            try:
                verify_certificate_against_ca_bundle(certificate_der, preferred_bundle)
                return preferred_bundle
            except Exception:
                pass

        hostname, _ = self._endpoint_hostname_and_port(endpoint)
        if len(hostname) == 0:
            return ""

        lookup_entry = self._dynamic_ca_lookup.get(hostname)
        if isinstance(lookup_entry, dict):
            cached_bundle = self._resolve_lookup_bundle_path(
                str(lookup_entry.get("provider_validation_bundle", "")).strip()
            )
            if len(cached_bundle) > 0:
                try:
                    verify_certificate_against_ca_bundle(certificate_der, cached_bundle)
                    return cached_bundle
                except Exception:
                    pass

        dynamic_bundle = self._build_dynamic_validation_bundle(
            certificate_der,
            hostname=hostname,
            trust_hint_ci_pkid=trust_hint_ci_pkid,
        )
        if len(dynamic_bundle) == 0:
            return ""
        verify_certificate_against_ca_bundle(certificate_der, dynamic_bundle)
        return dynamic_bundle

    def initiate_authentication(self, request_obj: InitiateAuthenticationRequest) -> InitiateAuthenticationResponse:
        """Send ES9+.InitiateAuthentication and return the server-signed payload (SGP.22 §5.7.13)."""
        payload = {
            "euiccChallenge": request_obj.euicc_challenge,
            "euiccInfo1": request_obj.euicc_info1,
            "smdpAddress": request_obj.smdp_address,
        }
        response = self._post_json(
            "/gsma/rsp2/es9plus/initiateAuthentication",
            payload,
            trust_hint_ci_pkid=request_obj.euicc_ci_pkid_hint,
        )
        return InitiateAuthenticationResponse(
            transaction_id=self._string_field(response, "transactionId"),
            server_signed1=self._string_field(response, "serverSigned1"),
            server_signature1=self._string_field(response, "serverSignature1"),
            server_certificate=self._string_field(response, "serverCertificate"),
            euicc_ci_pkid_to_be_used=self._string_field(response, "euiccCiPKIdToBeUsed"),
        )

    def authenticate_client(self, request_obj: AuthenticateClientRequest) -> AuthenticateClientResponse:
        """Send ES9+.AuthenticateClient and return the server-signed2 payload (SGP.22 §5.7.14)."""
        payload = {
            "transactionId": request_obj.transaction_id,
            "authenticateServerResponse": request_obj.authenticate_server_response,
        }
        response = self._post_json("/gsma/rsp2/es9plus/authenticateClient", payload)
        return AuthenticateClientResponse(
            transaction_id=self._string_field(response, "transactionId", request_obj.transaction_id),
            profile_metadata=response.get("profileMetadata"),
            smdp_signed2=self._string_field(response, "smdpSigned2"),
            smdp_signature2=self._string_field(response, "smdpSignature2"),
            smdp_certificate=self._string_field(response, "smdpCertificate"),
            event_entries=response["eventEntries"] if isinstance(response.get("eventEntries"), list) else None,
        )

    def get_bound_profile_package(
        self, request_obj: GetBoundProfilePackageRequest
    ) -> GetBoundProfilePackageResponse:
        """Send ES9+.GetBoundProfilePackage and return the BPP download response (SGP.22 §5.7.15)."""
        payload = {
            "transactionId": request_obj.transaction_id,
            "prepareDownloadResponse": request_obj.prepare_download_response,
        }
        response = self._post_json("/gsma/rsp2/es9plus/getBoundProfilePackage", payload)
        bpp = self._string_field(response, "boundProfilePackage")
        return GetBoundProfilePackageResponse(bound_profile_package=bpp)

    def cancel_session(self, request_obj: CancelSessionRequest) -> dict:
        payload = {
            "transactionId": request_obj.transaction_id,
            "cancelSessionResponse": request_obj.cancel_session_response,
        }
        return self._post_json("/gsma/rsp2/es9plus/cancelSession", payload)

    def handle_notification(self, request_obj: HandleNotificationRequest) -> dict:
        payload = {
            "pendingNotification": request_obj.pending_notification,
        }
        # SGP.22 §5.6.4: notifications carry the FQDN of the SM-DP+ that
        # minted them. Route the POST there when present, so a card with
        # mixed-origin notifications (live + test, or two different live
        # operators) reaches each target with the correct TLS trust
        # context, instead of every notification timing out against a
        # stale base URL.
        target_base_url = self._resolve_handle_notification_base_url(
            getattr(request_obj, "smdp_address", "")
        )
        return self._post_json_to_base_url(
            target_base_url,
            "/gsma/rsp2/es9plus/handleNotification",
            payload,
            tls_log_label="ES9-handleNotification",
        )

    def _resolve_handle_notification_base_url(self, smdp_address: str) -> str:
        candidate = smdp_address.strip() if isinstance(smdp_address, str) else ""
        if len(candidate) == 0:
            return self._base_url
        lowered = candidate.lower()
        if lowered.startswith("http://") or lowered.startswith("https://"):
            return candidate.rstrip("/")
        # The SM-DP+ of a running Local eIM service answers on its loopback URL,
        # the way the download itself reached it.
        local = local_eim_service_route(candidate.rstrip("/"))
        if local:
            return local
        # notificationAddress is an FQDN (SGP.22 v3.1 §5.7.9 NotificationMetadata, p.331), so
        # it names no port: the SM-DP+ this client is configured for keeps the configured URL.
        if lowered.rstrip("/") == (urlparse(self._base_url).hostname or ""):
            return self._base_url
        return f"https://{candidate.rstrip('/')}"

    def get_eim_package(self, request_obj: EimPollRequest) -> EimPollResponse:
        response = self._dispatch_eim_request(request_obj)
        return self._decode_eim_poll_response(response)

    def provide_eim_package_result(self, request_obj: EimPollRequest) -> dict:
        return self._dispatch_eim_request(request_obj)

    def handle_notification_esipa(self, request_obj: EimPollRequest) -> dict:
        """ESipa.HandleNotification: ``raw_body`` is a HandleNotificationEsipa (BF3D).

        A Notification function, so the eIM answers HTTP 204 with an empty
        body (SGP.32 v1.3 section 6.1, SGP.22 v3.1 section 6.3) and the
        result is an empty dict.
        """
        if bytes(request_obj.raw_body or b"").startswith(bytes.fromhex("BF3D")) is False:
            raise ValueError("ESipa.HandleNotification body is not a BF3D HandleNotificationEsipa.")
        return self._dispatch_eim_request(request_obj)

    def poll_eim(self, request_obj: EimPollRequest) -> EimPollResponse:
        response = self._dispatch_eim_request(request_obj)
        return self._decode_eim_poll_response(response)

    def _dispatch_eim_request(self, request_obj: EimPollRequest) -> dict:
        base_url = self._resolve_eim_base_url(request_obj.eim_fqdn)
        if self._eim_transport_mode == EIM_TRANSPORT_MODE_ESIPA_JSON:
            return self._dispatch_eim_json_binding(base_url, request_obj)
        if request_obj.raw_body is not None and len(request_obj.raw_body) > 0:
            return self._post_eim_binary(
                base_url,
                request_obj.raw_body,
                request_obj.trusted_tls_public_key_data,
            )
        return self._poll_eim_json(base_url, request_obj)

    def _decode_eim_poll_response(self, response: dict) -> EimPollResponse:
        package_list = self._list_of_strings_field(
            response,
            "euiccPackageList",
            "packages",
            "packageList",
            "requestPackageJson",
        )
        if len(package_list) == 0:
            for wrapper in ("body", "data", "getEimPackageResponse", "getEimPackageOk"):
                if isinstance(response.get(wrapper), dict):
                    package_list = self._list_of_strings_field(
                        response[wrapper],
                        "euiccPackageList",
                        "packages",
                        "packageList",
                        "requestPackageJson",
                    )
                    if len(package_list) > 0:
                        break
        if len(package_list) == 0:
            package_value = self._first_string_field(
                response,
                "euiccPackage",
                "packageData",
                "euiccPackageRequest",
                "requestPackageJson",
            )
            if len(package_value) > 0:
                package_list = [package_value]
        return EimPollResponse(
            transaction_id=self._first_string_field(response, "transactionId", "transactionID", "eimTransactionId"),
            euicc_package_list=package_list,
            package_format=self._first_string_field(response, "packageFormat", "euiccPackageFormat"),
            polling_complete=self._bool_field(response, "pollingComplete", default=True),
            retry_after_seconds=self._int_field(response, "retryAfterSeconds", default=self._int_field(response, "retryCounter", default=0)),
            eim_result_code=self._eim_result_code_field(response),
        )

    def _poll_eim_json(self, base_url: str, request_obj: EimPollRequest) -> dict:
        payload = self._build_eim_json_payload(request_obj)
        if len(request_obj.euicc_package_result) > 0:
            try:
                result_preview = base64.b64decode(request_obj.euicc_package_result, validate=True)
            except Exception:
                result_preview = b""
            if len(result_preview) > 0:
                print(
                    f"[*] eIM JSON continuation: euiccPackageResult len={len(result_preview)} "
                    f"first={result_preview[:min(32, len(result_preview))].hex().upper()}"
                )
            else:
                print("[*] eIM JSON continuation: euiccPackageResult present (base64 decode unavailable).")
        if self._eim_transport_mode == EIM_TRANSPORT_MODE_ESIPA:
            return self._post_json_to_base_url(
                base_url,
                self._normalized_eim_http_path(),
                payload,
                protocol_header=self._eim_http_protocol,
                pinned_tls_public_key_data=request_obj.trusted_tls_public_key_data,
                use_configured_ca_bundle=True,
                tls_log_label="eIM",
                user_agent=ESIPA_USER_AGENT,
            )
        if self._eim_transport_mode == EIM_TRANSPORT_MODE_REST_RESOURCE:
            return self._poll_eim_via_rest_resource(base_url, payload)
        raise ValueError(
            f"Unsupported eIM transport mode: {self._eim_transport_mode}. "
            f"Expected {EIM_TRANSPORT_MODE_ESIPA} or {EIM_TRANSPORT_MODE_REST_RESOURCE}."
        )

    def _dispatch_eim_json_binding(self, base_url: str, request_obj: EimPollRequest) -> dict:
        """ESipa over the SGP.32 v1.3 section 6.4 JSON binding.

        GetEimPackage posts eidValue with the optional notifyStateChange,
        stateChangeCause and rPlmn members to /gsma/rsp2/esipa/getEimPackage
        and receives one of euiccPackageRequest, ipaEuiccDataRequest,
        profileDownloadTriggerRequest (base64 DER) or eimPackageError.
        ProvideEimPackageResult posts the base64 EimPackageResult to
        /gsma/rsp2/esipa/provideEimPackageResult and receives the optional
        eimAcknowledgements. HandleNotification posts the base64
        ProvideEimPackageResult to /gsma/rsp2/esipa/handleNotification
        (section 6.4.1.7) and has no response body.
        """
        raw_body = bytes(request_obj.raw_body or b"")
        if raw_body.startswith(bytes.fromhex("BF50")):
            path = "/gsma/rsp2/esipa/provideEimPackageResult"
            payload = self._json_provide_eim_package_result_body(raw_body)
        elif raw_body.startswith(bytes.fromhex("BF3D")):
            return self._post_json_to_base_url(
                base_url,
                "/gsma/rsp2/esipa/handleNotification",
                self._json_handle_notification_body(raw_body),
                protocol_header=self._eim_http_protocol,
                pinned_tls_public_key_data=request_obj.trusted_tls_public_key_data,
                use_configured_ca_bundle=True,
                tls_log_label="eIM",
                user_agent=ESIPA_USER_AGENT,
            )
        else:
            path = "/gsma/rsp2/esipa/getEimPackage"
            payload = self._json_get_eim_package_body(raw_body, request_obj)
        response = self._post_json_to_base_url(
            base_url,
            path,
            payload,
            protocol_header=self._eim_http_protocol,
            pinned_tls_public_key_data=request_obj.trusted_tls_public_key_data,
            use_configured_ca_bundle=True,
            tls_log_label="eIM",
            user_agent=ESIPA_USER_AGENT,
        )
        if path.endswith("/provideEimPackageResult"):
            return self._decode_json_provide_eim_package_result_response(response)
        return self._decode_json_get_eim_package_response(response)

    def _json_get_eim_package_body(self, raw_body: bytes, request_obj: EimPollRequest) -> dict:
        body: dict = {}
        eid_digits = "".join(character for character in str(request_obj.eid or "") if character.isdigit())
        if raw_body.startswith(bytes.fromhex("BF4F")):
            root, _ = self._read_tlv_at(raw_body, 0)
            value = root[1] if root is not None else b""
            offset = 0
            while offset < len(value):
                item, offset = self._read_tlv_at(value, offset)
                if item is None:
                    break
                tag_bytes, item_value, _ = item
                if tag_bytes == b"\x5A":
                    eid_digits = item_value.hex().upper()
                elif tag_bytes == b"\x80":
                    body["notifyStateChange"] = True
                elif tag_bytes == b"\x81" and len(item_value) > 0:
                    body["stateChangeCause"] = int.from_bytes(item_value, "big", signed=False)
                elif tag_bytes == b"\x82" and len(item_value) > 0:
                    body["rPlmn"] = base64.b64encode(item_value).decode("ascii")
        if len(eid_digits) != 32:
            raise ValueError("ESipa GetEimPackage needs the 32-digit EID as eidValue.")
        return {"eidValue": eid_digits, **body}

    def _json_provide_eim_package_result_body(self, raw_body: bytes) -> dict:
        root, _ = self._read_tlv_at(raw_body, 0)
        if root is None:
            raise ValueError("ProvideEimPackageResult body is not a BF50 TLV.")
        body: dict = {}
        value = root[1]
        offset = 0
        while offset < len(value):
            item, next_offset = self._read_tlv_at(value, offset)
            if item is None:
                break
            tag_bytes, item_value, _ = item
            if tag_bytes == b"\x5A":
                body["eidValue"] = item_value.hex().upper()
            else:
                body["eimPackageResult"] = base64.b64encode(value[offset:next_offset]).decode("ascii")
            offset = next_offset
        if "eimPackageResult" not in body:
            raise ValueError("ProvideEimPackageResult body carries no EimPackageResult.")
        return body

    def _json_handle_notification_body(self, raw_body: bytes) -> dict:
        """JSON requestBody of ESipa.HandleNotification (SGP.32 v1.3 section 6.4.1.7).

        This IPA sends only the provideEimPackageResult alternative of
        HandleNotificationEsipa (section 6.3.2.4); the field carries its BF50 TLV.
        """
        root, _ = self._read_tlv_at(raw_body, 0)
        if root is None:
            raise ValueError("HandleNotificationEsipa body is not a BF3D TLV.")
        alternative, alternative_end = self._read_tlv_at(root[1], 0)
        if alternative is None or alternative[0] != bytes.fromhex("BF50"):
            raise ValueError("HandleNotificationEsipa carries no provideEimPackageResult (BF50).")
        return {"provideEimPackageResult": base64.b64encode(root[1][:alternative_end]).decode("ascii")}

    def _decode_json_get_eim_package_response(self, response: dict) -> dict:
        if isinstance(response, dict) is False:
            return {"euiccPackageList": [], "pollingComplete": True}
        for key in ("euiccPackageRequest", "ipaEuiccDataRequest", "profileDownloadTriggerRequest"):
            value = response.get(key)
            if isinstance(value, str) and len(value.strip()) > 0:
                return {"euiccPackageList": [value.strip()], "pollingComplete": False}
        if "eimPackageError" in response:
            try:
                code = int(response.get("eimPackageError"))
            except (TypeError, ValueError):
                code = 127
            return {"euiccPackageList": [], "pollingComplete": True, "eimResultCode": code}
        return {"euiccPackageList": [], "pollingComplete": True}

    def _decode_json_provide_eim_package_result_response(self, response: dict) -> dict:
        acknowledgements = ""
        if isinstance(response, dict):
            acknowledgements = str(response.get("eimAcknowledgements", "") or "").strip()
        return {
            "euiccPackageList": [],
            "pollingComplete": True,
            "packageFormat": "eimAcknowledgements" if len(acknowledgements) > 0 else "emptyResponse",
            "eimAcknowledgements": acknowledgements,
        }

    def _build_eim_json_payload(self, request_obj: EimPollRequest) -> dict:
        payload = {
            "eimFqdn": request_obj.eim_fqdn,
            "eimId": request_obj.eim_id,
            "eimIdType": request_obj.eim_id_type,
            "counterValue": request_obj.counter_value,
            "associationToken": request_obj.association_token,
            "supportedProtocol": request_obj.supported_protocol,
            "euiccCiPKId": request_obj.euicc_ci_pkid,
            "indirectProfileDownload": request_obj.indirect_profile_download,
            "euiccConfiguredData": request_obj.euicc_configured_data,
            "eimConfigurationData": request_obj.eim_configuration_data,
            "euiccInfo1": request_obj.euicc_info1,
            "euiccInfo2": request_obj.euicc_info2,
            "eid": request_obj.eid,
            "matchingId": request_obj.matching_id,
            "euiccPackageResult": request_obj.euicc_package_result,
        }
        if len(request_obj.transaction_id) > 0:
            payload["transactionId"] = request_obj.transaction_id
        if len(request_obj.euicc_challenge) > 0:
            payload["euiccChallenge"] = request_obj.euicc_challenge
        return payload

    def _post_eim_binary_over_trust_path(
        self,
        request: urllib.request.Request,
        endpoint: str,
    ) -> bytes:
        """Send the eIM POST over the configured HTTPS trust path."""
        ssl_context = self._build_ssl_context_for_endpoint(
            endpoint,
            use_configured_ca_bundle=True,
            log_label="eIM",
        )
        try:
            response_handle = self._open_http_response(
                request,
                ssl_context,
                endpoint,
                label="eIM",
                timeout_seconds=self._eim_timeout_seconds,
            )
            with response_handle as resp:
                return self._read_http_response_bytes(resp, endpoint, label="eIM")
        except Exception as error:
            resolved_bundle = self._resolve_dynamic_ca_bundle_for_endpoint(
                endpoint,
                trust_hint_ci_pkid="",
                initial_error=error,
            )
            if len(resolved_bundle) == 0:
                raise IOError(
                    f"ES9 request failed for {endpoint}: {error}"
                ) from error
            retry_ctx = self._create_default_context_with_bundle(resolved_bundle)
            response_handle = self._open_http_response(
                request,
                retry_ctx,
                endpoint,
                label="eIM",
                timeout_seconds=self._eim_timeout_seconds,
            )
            with response_handle as resp:
                return self._read_http_response_bytes(resp, endpoint, label="eIM")

    def post_esipa(self, eim_fqdn: str, body: bytes, pinned_tls_public_key_data: bytes = b"") -> bytes:
        """POST one ESipa ASN.1 request to the eIM and return its raw answer (empty for HTTP 204).

        The indirect profile download (SGP.32 v1.3 §3.2.3.2) sends BF39 / BF3B /
        BF3A / BF41 this way: their answers are not GetEimPackage responses, so
        they bypass the parser of ``_post_eim_binary``.
        """
        base_url = self._resolve_eim_base_url(eim_fqdn)
        return self._post_eim_binary_raw(base_url, bytes(body), bytes(pinned_tls_public_key_data or b""))

    def _post_eim_binary(
        self,
        base_url: str,
        body: bytes,
        pinned_tls_public_key_data: bytes,
    ) -> dict:
        raw = self._post_eim_binary_raw(base_url, body, pinned_tls_public_key_data)
        endpoint = base_url.rstrip("/") + self._normalized_eim_http_path()
        if len(raw) == 0:
            return {}
        is_json = raw.lstrip().startswith(b"{")
        debug_print(f"[*] eIM response: len={len(raw)} format={'JSON' if is_json else 'binary'} "
              f"first={raw[:min(64, len(raw))].hex().upper()}")
        if is_json:
            decoded = json.loads(raw.decode("utf-8"))
            pkg_key = "euiccPackageList" if "euiccPackageList" in decoded else "packages" if "packages" in decoded else None
            pkg_count = len(decoded.get(pkg_key or "", [])) if pkg_key else 0
            debug_print(f"[*] eIM JSON keys={list(decoded.keys())} package_key={pkg_key} package_count={pkg_count}")
            if pkg_count == 0:
                self._dump_eim_response_for_debug(raw)
        else:
            try:
                decoded = json.loads(raw.decode("utf-8"))
                debug_print(f"[*] eIM parsed as JSON (fallback) keys={list(decoded.keys())}")
            except (ValueError, UnicodeDecodeError):
                decoded = self._parse_eim_binary_response(raw)
                pkg_count = len(decoded.get("euiccPackageList", []))
                rc = decoded.get("eimResultCode")
                rc_str = ""
                if rc is not None:
                    rc_name = self._eim_package_error_name(rc)
                    rc_str = f" eimPackageError={rc_name}"
                debug_print(f"[*] eIM binary parsed: packages={pkg_count} "
                      f"pollingComplete={decoded.get('pollingComplete')}{rc_str}")
                if pkg_count == 0:
                    self._dump_eim_response_for_debug(raw)
        self._raise_for_execution_status(decoded, endpoint)
        return decoded

    def _post_eim_binary_raw(
        self,
        base_url: str,
        body: bytes,
        pinned_tls_public_key_data: bytes,
    ) -> bytes:
        path = self._normalized_eim_http_path()
        endpoint = base_url.rstrip("/") + path
        body_hex = body.hex().upper()
        if len(body) <= 64:
            debug_print(f"[*] eIM request: POST {endpoint} body_len={len(body)} hex={body_hex}")
        else:
            debug_print(f"[*] eIM request: POST {endpoint} body_len={len(body)} first={body[:min(32, len(body))].hex().upper()}")
        if body.startswith(bytes.fromhex("BF50")):
            debug_print(f"[*] eIM request full ProvideEimPackageResult hex={body_hex}")
        elif body.startswith(bytes.fromhex("BF3D")):
            debug_print(f"[*] eIM request full HandleNotificationEsipa hex={body_hex}")
        headers = {
            "Content-Type": "application/x-gsma-rsp-asn1",
            "Accept": "application/json, application/x-gsma-rsp-asn1",
            "User-Agent": ESIPA_USER_AGENT,
        }
        if len(self._eim_http_protocol.strip()) > 0:
            headers["X-Admin-Protocol"] = self._eim_http_protocol
        request = urllib.request.Request(endpoint, data=body, method="POST", headers=headers)
        use_pinned_first = (
            endpoint.lower().startswith("https://")
            and len(pinned_tls_public_key_data) > 0
            and self.get_eim_tls_public_key_pinning_enabled()
        )
        if use_pinned_first:
            debug_print(
                "[*] eIM transport: pinned TLS public key available from BF55 "
                "metadata; using direct pinned path."
            )
            pinned_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            pinned_ctx.check_hostname = False
            pinned_ctx.verify_mode = ssl.CERT_NONE
            try:
                response_handle = self._open_http_response(
                    request,
                    pinned_ctx,
                    endpoint,
                    label="eIM",
                    timeout_seconds=self._eim_timeout_seconds,
                    pinned_tls_spki=pinned_tls_public_key_data,
                )
                with response_handle as resp:
                    raw = self._read_http_response_bytes(
                        resp,
                        endpoint,
                        label="eIM",
                    )
            except PinnedTlsMismatchError:
                if pinning_required():
                    raise
                # A rotated eIM leaf invalidates the BF55 pin without making
                # the endpoint unreachable, so the poll continues over the
                # CA-verified trust path instead of failing the whole sweep.
                debug_print(
                    "[*] eIM transport: BF55 pinned TLS key did not match; "
                    "continuing over the CA-verified trust path."
                )
                raw = self._post_eim_binary_over_trust_path(request, endpoint)
            except Exception:
                # Let the orchestrator's outer wrap supply the canonical
                # ``Provider getEimPackage failed: ...`` prefix so it is
                # not repeated twice in the surfaced error message.
                raise
        else:
            if len(pinned_tls_public_key_data) == 0:
                debug_print(
                    "[*] eIM transport: no pinned TLS public key available "
                    "from BF55 metadata."
                )
            else:
                debug_print(
                    "[*] eIM transport: BF55 TLS public key pinning disabled "
                    "for this runtime; using configured HTTPS trust path."
                )
            raw = self._post_eim_binary_over_trust_path(request, endpoint)
        return raw

    def _dump_eim_response_for_debug(self, raw: bytes) -> None:
        try:
            debug_dir_override = str(os.environ.get("EIM_DEBUG_DIR", "")).strip()
            if len(debug_dir_override) > 0:
                debug_dir = os.path.abspath(os.path.expanduser(debug_dir_override))
                os.makedirs(debug_dir, exist_ok=True)
            else:
                # The Workspace is run data, apart from the sources: in a
                # checkout the runtime root is the checkout itself, and
                # SCP11/eim_local there is the Local eIM's package folder.
                debug_dir = ensure_workspace_dir("SCP11", "live", "debug")
            hex_path = os.path.join(debug_dir, "eim_last_response_hex.txt")
            bin_path = os.path.join(debug_dir, "eim_last_response.bin")
            with open(hex_path, "w", encoding="utf-8") as f:
                f.write(f"len={len(raw)}\n")
                f.write(raw.hex().upper())
            with open(bin_path, "wb") as f:
                f.write(raw)
            debug_print(f"[*] eIM response dumped (packages=0): {hex_path} {bin_path}")
        except Exception as err:
            debug_print(f"[*] eIM debug dump failed: {err}")

    def _read_tlv_at(self, data: bytes, offset: int):
        if offset >= len(data) or offset + 2 > len(data):
            return None, offset
        tag_start = offset
        offset += 1
        if data[tag_start] & 0x1F == 0x1F:
            while offset < len(data):
                offset += 1
                if data[offset - 1] & 0x80 == 0:
                    break
            else:
                return None, offset
        tag_bytes = data[tag_start:offset]
        if offset >= len(data):
            return None, offset
        length_byte = data[offset]
        offset += 1
        if length_byte & 0x80:
            num_len = length_byte & 0x7F
            # The indefinite form (0x80) and the reserved 0xFF are not DER;
            # four length octets cover any ESipa message (X.690 8.1.3.5).
            if num_len == 0 or num_len > 4 or offset + num_len > len(data):
                return None, offset
            length = 0
            for _ in range(num_len):
                length = (length << 8) | data[offset]
                offset += 1
        else:
            length = length_byte
        value_start = offset
        value_end = value_start + length
        if value_end > len(data):
            return None, offset
        value = data[value_start:value_end]
        return (tag_bytes, value, value_end), value_end

    def _eim_package_error_name(self, code: int) -> str:
        """Map GetEimPackageResponse eimPackageError INTEGER to name (SGP.32)."""
        return describe_sgp32_eim_package_error(int(code))

    def _parse_eim_binary_response(self, raw: bytes) -> dict:
        """Parse eIM binary (ASN.1/BER-TLV) response; extract packages, pollingComplete, eimResultCode."""
        out = {
            "transactionId": "",
            "euiccPackageList": [],
            "pollingComplete": True,
            "packageFormat": "",
            "eimResultCode": None,
        }
        if len(raw) == 0:
            return out
        packages = []
        idx = 0
        while idx < len(raw):
            start_idx = idx
            tlv, next_idx = self._read_tlv_at(raw, idx)
            if tlv is None:
                break
            tag_bytes, value, _ = tlv
            idx = next_idx
            raw_tlv = raw[start_idx:next_idx]
            if len(tag_bytes) == 0:
                continue
            tag_first = tag_bytes[0]
            if (
                len(tag_bytes) >= 2
                and tag_bytes[0] == 0xBF
                and tag_bytes[1] == 0x4F
                and len(value) == 3
                and value[0:1] == b"\x02"
                and value[1] == 1
            ):
                result_code = value[2]
                if out.get("eimResultCode") is None:
                    out["eimResultCode"] = result_code
                if result_code == 0x7F or result_code == 0:
                    out["pollingComplete"] = True
                continue
            if tag_first == 0x0F and len(value) == 3 and value[0:1] == b"\x02" and value[1] == 1:
                result_code = value[2]
                if out.get("eimResultCode") is None:
                    out["eimResultCode"] = result_code
                if result_code == 0x7F or result_code == 0:
                    out["pollingComplete"] = True
                continue
            if tag_bytes in (b"\xBF\x51", b"\xBF\x52", b"\xBF\x54") and len(raw_tlv) > 0:
                try:
                    packages.append(base64.b64encode(raw_tlv).decode("ascii"))
                    out["pollingComplete"] = False
                except Exception:
                    pass
                continue
            # The acknowledged sequence numbers travel on in the JSON binding's
            # form (base64 of the BF53 TLV), so the IPA can remove those
            # results from the eUICC (SGP.32 v1.3 §3.3.1 step 15).
            if tag_bytes == b"\xBF\x50":
                out["pollingComplete"] = True
                if len(value) >= 3 and value.startswith(b"\xBF\x53"):
                    out["packageFormat"] = "eimAcknowledgements"
                    out["eimAcknowledgements"] = base64.b64encode(value).decode("ascii")
                    continue
                if len(value) == 2 and value == b"\x30\x00":
                    out["packageFormat"] = "emptyResponse"
                    continue
                if len(value) == 3 and value[0:1] == b"\x02" and value[1] == 1:
                    out["eimResultCode"] = value[2]
                    out["packageFormat"] = "provideEimPackageResultError"
                    continue
            if tag_bytes == b"\xBF\x53":
                out["pollingComplete"] = True
                out["packageFormat"] = "eimAcknowledgements"
                out["eimAcknowledgements"] = base64.b64encode(raw_tlv).decode("ascii")
                continue
            if tag_first == 0x04 and len(value) > 0:
                try:
                    packages.append(base64.b64encode(value).decode("ascii"))
                except Exception:
                    pass
                continue
            if tag_first == 0x0C and len(value) > 0:
                try:
                    s = value.decode("ascii", errors="ignore").strip()
                    if len(s) >= 16 and all(c in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=" for c in s):
                        packages.append(s)
                except Exception:
                    pass
                continue
            constructed = (tag_first & 0x20) != 0
            if (
                constructed
                or tag_first in (0x30, 0x31, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0x81, 0x82, 0x83, 0x84, 0xBF)
                or (len(tag_bytes) > 1 and tag_bytes[0] == 0xBF)
            ):
                inner = self._parse_eim_binary_response(value)
                if inner.get("euiccPackageList"):
                    packages.extend(inner["euiccPackageList"])
                if inner.get("transactionId"):
                    out["transactionId"] = inner["transactionId"]
                if "pollingComplete" in inner:
                    out["pollingComplete"] = inner["pollingComplete"]
                if out.get("eimResultCode") is None and inner.get("eimResultCode") is not None:
                    out["eimResultCode"] = inner["eimResultCode"]
                if tag_bytes == b"\xBF\x4F":
                    alternative = self._unrecognised_get_eim_package_alternative(value, inner)
                    if len(alternative) > 0:
                        packages.append(base64.b64encode(alternative).decode("ascii"))
                        out["pollingComplete"] = False
        if packages:
            out["euiccPackageList"] = packages
        return out

    def _unrecognised_get_eim_package_alternative(self, value: bytes, inner: dict) -> bytes:
        """Return the GetEimPackageResponse alternative the parser found nothing in, or b"".

        SGP.32 v1.3 §6.3.2.6 defines four alternatives: 'BF51', 'BF52', 'BF54'
        and the eimPackageError INTEGER. An eIM may serve one of its own, and it
        manages its pending packages when their result arrives (§5.14.6); one
        dropped here stays pending and holds the packages queued behind it. It
        is handed on as a package so the orchestrator answers it.
        """
        if inner.get("euiccPackageList") or inner.get("eimResultCode") is not None:
            return b""
        item, end = self._read_tlv_at(value, 0)
        if item is None or end != len(value):
            return b""
        if item[0] in (b"\xBF\x51", b"\xBF\x52", b"\xBF\x54", b"\x02"):
            return b""
        debug_print(
            f"[*] eIM response: GetEimPackageResponse alternative tag={item[0].hex().upper()} "
            "is not defined by SGP.32; passing it on as a package."
        )
        return value[:end]

    def _poll_eim_via_rest_resource(self, base_url: str, payload: dict) -> dict:
        create_path = self._normalized_rest_create_path()
        lookup_template = self._eim_rest_lookup_path_template.strip()
        if len(lookup_template) == 0:
            raise ValueError("EIM_REST_LOOKUP_PATH_TEMPLATE is empty.")
        raise NotImplementedError(
            "Configured eIM transport mode is rest_resource. "
            "This mode requires a vendor-specific resource contract mapping "
            f"(create_path={create_path}, lookup_template={lookup_template}) "
            "and cannot be inferred from SGP.32 card data alone."
        )

    def _post_json(
        self,
        path: str,
        body: dict,
        protocol_header: str = "gsma/rsp/v2.2.0",
        trust_hint_ci_pkid: str = "",
    ) -> dict:
        return self._post_json_to_base_url(
            self._base_url,
            path,
            body,
            protocol_header=protocol_header,
            trust_hint_ci_pkid=trust_hint_ci_pkid,
        )

    def _post_json_to_base_url(
        self,
        base_url: str,
        path: str,
        body: dict,
        protocol_header: str = "gsma/rsp/v2.1.0",
        pinned_tls_public_key_data: bytes = b"",
        trust_hint_ci_pkid: str = "",
        use_configured_ca_bundle: bool = True,
        tls_log_label: str = "ES9",
        user_agent: str = ES9_USER_AGENT,
    ) -> dict:
        endpoint = base_url.rstrip("/") + path
        payload = json.dumps(body).encode("utf-8")
        debug_print(
            f"[*] ES9 request: POST {endpoint} json_len={len(payload)} "
            f"keys={list(body.keys())}"
        )
        request = urllib.request.Request(
            endpoint,
            data=payload,
            method="POST",
            headers=self._build_json_headers(protocol_header, user_agent),
        )

        ssl_context = None
        if endpoint.lower().startswith("https://"):
            ssl_context = self._build_ssl_context_for_endpoint(
                endpoint,
                trust_hint_ci_pkid=trust_hint_ci_pkid,
                use_configured_ca_bundle=use_configured_ca_bundle,
                log_label=tls_log_label,
            )

        try:
            raw_response = self._open_json_request(request, ssl_context)
        except Exception as error:
            resolved_bundle = self._resolve_dynamic_ca_bundle_for_endpoint(
                endpoint,
                trust_hint_ci_pkid=trust_hint_ci_pkid,
                initial_error=error,
            )
            if len(resolved_bundle) > 0:
                retry_context = self._create_default_context_with_bundle(resolved_bundle)
                try:
                    raw_response = self._open_json_request(request, retry_context)
                except Exception as retry_error:
                    raise IOError(f"ES9 request failed for {endpoint}: {retry_error}") from retry_error
            elif self._should_retry_with_pinned_tls(error, endpoint, pinned_tls_public_key_data):
                print("[*] ES9 transport: retrying with dynamically trusted pinned TLS certificate from card metadata.")
                retry_context = self._build_pinned_tls_context(endpoint, pinned_tls_public_key_data)
                try:
                    raw_response = self._open_json_request(request, retry_context)
                except Exception as retry_error:
                    raise IOError(f"ES9 request failed for {endpoint}: {retry_error}") from retry_error
            else:
                raise IOError(f"ES9 request failed for {endpoint}: {error}") from error

        if len(raw_response.strip()) == 0:
            return {}

        try:
            decoded = json.loads(raw_response)
        except json.JSONDecodeError:
            json_start = raw_response.find("{")
            if json_start == -1:
                raise IOError(f"ES9 response was not JSON: {raw_response}")
            trimmed = raw_response[json_start:]
            decoded = json.loads(trimmed)

        print(f"[*] ES9 JSON response keys={list(decoded.keys())}")
        self._raise_for_execution_status(decoded, endpoint)
        return decoded

    def _build_json_headers(self, protocol_header: str, user_agent: str = ES9_USER_AGENT) -> dict:
        # SGP.22 v3.1 section 6.5.1.4: a JSON binding is announced as
        # application/json;charset=UTF-8 and every request names its product.
        headers = {
            "Content-Type": "application/json;charset=UTF-8",
            "Accept": "application/json",
            "User-Agent": user_agent,
        }
        if len(protocol_header.strip()) > 0:
            headers["X-Admin-Protocol"] = protocol_header
        return headers

    def _open_json_request(self, request: urllib.request.Request, ssl_context: ssl.SSLContext | None) -> str:
        endpoint = request.full_url
        response_handle = self._open_http_response(
            request,
            ssl_context,
            endpoint,
            label="HTTP",
        )
        with response_handle as response:
            status = getattr(response, "status", None)
            self.last_http_status = int(status) if isinstance(status, int) else None
            raw = self._read_http_response_bytes(
                response,
                endpoint,
                label="HTTP",
            )
        return raw.decode("utf-8")

    def post_es9_asn1(self, body: bytes, protocol_header: str = "") -> bytes:
        """POST one ES9+ request in the ASN.1 binding to this SM-DP+ and return its answer as sent.

        SGP.22 v3.1 §6.6: a RemoteProfileProvisioningRequest 'A2' to
        /gsma/rsp2/asn1; an empty answer is HandleNotification's 204. The
        trust path is the one the JSON calls take, its CA bundle retry
        included; ``last_http_status`` keeps the status.
        """
        endpoint = self._base_url.rstrip("/") + "/gsma/rsp2/asn1"
        headers = {
            "Content-Type": "application/x-gsma-rsp-asn1",
            "Accept": "application/x-gsma-rsp-asn1",
            "User-Agent": ES9_USER_AGENT,
        }
        if len(protocol_header.strip()) > 0:
            headers["X-Admin-Protocol"] = protocol_header.strip()
        request = urllib.request.Request(endpoint, data=bytes(body), method="POST", headers=headers)
        ssl_context = None
        if endpoint.lower().startswith("https://"):
            ssl_context = self._build_ssl_context_for_endpoint(endpoint, log_label="ES9+")
        try:
            return self._open_asn1_request(request, ssl_context)
        except (OSError, http.client.HTTPException, ValueError) as error:
            resolved_bundle = self._resolve_dynamic_ca_bundle_for_endpoint(
                endpoint,
                trust_hint_ci_pkid="",
                initial_error=error,
            )
            if len(resolved_bundle) == 0:
                raise IOError(f"ES9+ request failed for {endpoint}: {error}") from error
            retry_context = self._create_default_context_with_bundle(resolved_bundle)
            try:
                return self._open_asn1_request(request, retry_context)
            except (OSError, http.client.HTTPException, ValueError) as retry_error:
                raise IOError(f"ES9+ request failed for {endpoint}: {retry_error}") from retry_error

    def _open_asn1_request(self, request: urllib.request.Request, ssl_context: ssl.SSLContext | None) -> bytes:
        endpoint = request.full_url
        response_handle = self._open_http_response(request, ssl_context, endpoint, label="ES9+")
        with response_handle as response:
            status = getattr(response, "status", None)
            self.last_http_status = int(status) if isinstance(status, int) else None
            return self._read_http_response_bytes(response, endpoint, label="ES9+")

    def _open_http_response(
        self,
        request: urllib.request.Request,
        ssl_context: ssl.SSLContext | None,
        endpoint: str,
        label: str,
        timeout_seconds: int | None = None,
        pinned_tls_spki: bytes | None = None,
    ):
        parsed = urlparse(endpoint)
        connection = self._create_http_connection(
            parsed,
            ssl_context,
            timeout_seconds=timeout_seconds,
        )
        request_path = self._request_target_path(parsed)
        connect_started_at = time.monotonic()
        try:
            connection.connect()
        except Exception as error:
            self._log_http_stage_failure(
                label=label,
                endpoint=endpoint,
                stage="connect/tls",
                started_at=connect_started_at,
                error=error,
            )
            close_connection = getattr(connection, "close", None)
            if callable(close_connection):
                close_connection()
            raise
        connect_elapsed_ms = int((time.monotonic() - connect_started_at) * 1000)
        debug_print(f"[*] {label} transport: connect/TLS completed in {connect_elapsed_ms} ms.")

        if pinned_tls_spki is not None and len(pinned_tls_spki) > 0:
            tls_sock = getattr(connection, "sock", None)
            if tls_sock is not None and hasattr(tls_sock, "getpeercert"):
                peer_der = tls_sock.getpeercert(binary_form=True)
                if peer_der is None:
                    close_fn = getattr(connection, "close", None)
                    if callable(close_fn):
                        close_fn()
                    raise IOError(
                        "eIM TLS endpoint presented no certificate for "
                        f"pinned key verification: {endpoint}"
                    )
                peer_certificate = crypto_x509.load_der_x509_certificate(peer_der)
                presented_spki = peer_certificate.public_key().public_bytes(
                    encoding=serialization.Encoding.DER,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo,
                )
                # This context was built with CERT_NONE, so the request body
                # must not go out on it. Callers able to rebuild the connection
                # over a CA-verified path catch PinnedTlsMismatchError there.
                if hmac.compare_digest(presented_spki, pinned_tls_spki) is False:
                    close_fn = getattr(connection, "close", None)
                    if callable(close_fn):
                        close_fn()
                    raise PinnedTlsMismatchError(
                        f"Pinned TLS public key mismatch for {label} endpoint "
                        f"{endpoint}."
                    )
                debug_print(
                    f"[*] {label} transport: pinned TLS SPKI verified "
                    f"on live connection."
                )

        send_started_at = time.monotonic()
        request_body = request.data
        if isinstance(request_body, bytes) is False:
            request_body = b"" if request_body is None else bytes(request_body)
        try:
            request_headers = {}
            for header_name, header_value in request.header_items():
                request_headers[header_name] = header_value
            connection.request(
                request.get_method(),
                request_path,
                body=request_body,
                headers=request_headers,
            )
        except Exception as error:
            self._log_http_stage_failure(
                label=label,
                endpoint=endpoint,
                stage="request-send",
                started_at=send_started_at,
                error=error,
            )
            close_connection = getattr(connection, "close", None)
            if callable(close_connection):
                close_connection()
            raise
        send_elapsed_ms = int((time.monotonic() - send_started_at) * 1000)
        debug_print(
            f"[*] {label} transport: request sent in {send_elapsed_ms} ms "
            f"(bytes={len(request_body)})."
        )

        header_started_at = time.monotonic()
        try:
            response = connection.getresponse()
        except Exception as error:
            self._log_http_stage_failure(
                label=label,
                endpoint=endpoint,
                stage="response-headers",
                started_at=header_started_at,
                error=error,
            )
            close_connection = getattr(connection, "close", None)
            if callable(close_connection):
                close_connection()
            raise
        header_elapsed_ms = int((time.monotonic() - header_started_at) * 1000)
        status = getattr(response, "status", None)
        if status is None:
            debug_print(f"[*] {label} transport: response headers received in {header_elapsed_ms} ms.")
        else:
            debug_print(f"[*] {label} transport: response headers received in {header_elapsed_ms} ms (status={status}).")
        if isinstance(status, int) and status >= 400:
            error_body_started_at = time.monotonic()
            try:
                error_body = response.read()
            except Exception as error:
                self._log_http_stage_failure(
                    label=label,
                    endpoint=endpoint,
                    stage="response-body-read",
                    started_at=error_body_started_at,
                    error=error,
                )
                close_response = getattr(response, "close", None)
                if callable(close_response):
                    close_response()
                close_connection = getattr(connection, "close", None)
                if callable(close_connection):
                    close_connection()
                raise
            error_body_elapsed_ms = int((time.monotonic() - error_body_started_at) * 1000)
            print(
                f"[*] {label} transport: error response body read in "
                f"{error_body_elapsed_ms} ms (bytes={len(error_body)})."
            )
            close_response = getattr(response, "close", None)
            if callable(close_response):
                close_response()
            close_connection = getattr(connection, "close", None)
            if callable(close_connection):
                close_connection()
            raise urllib.error.HTTPError(
                endpoint,
                status,
                str(getattr(response, "reason", f"HTTP status {status}")),
                getattr(response, "headers", None),
                io.BytesIO(error_body),
            )
        return _ManagedHttpResponse(connection, response)

    def _create_http_connection(
        self,
        parsed_endpoint,
        ssl_context: ssl.SSLContext | None,
        timeout_seconds: int | None = None,
    ):
        hostname = parsed_endpoint.hostname or ""
        port = parsed_endpoint.port
        scheme = parsed_endpoint.scheme.lower()
        effective_timeout = self._timeout_seconds
        if isinstance(timeout_seconds, int) and timeout_seconds > 0:
            effective_timeout = timeout_seconds
        if scheme == "https":
            if port is None:
                port = 443
            return http.client.HTTPSConnection(
                hostname,
                port=port,
                timeout=effective_timeout,
                context=ssl_context,
            )
        if scheme == "http":
            if port is None:
                port = 80
            return http.client.HTTPConnection(
                hostname,
                port=port,
                timeout=effective_timeout,
            )
        raise ValueError(f"Unsupported URL scheme for HTTP request: {parsed_endpoint.scheme}")

    def _request_target_path(self, parsed_endpoint) -> str:
        request_path = parsed_endpoint.path or "/"
        if len(parsed_endpoint.query) > 0:
            request_path += f"?{parsed_endpoint.query}"
        return request_path

    def _read_http_response_bytes(
        self,
        response,
        endpoint: str,
        label: str,
    ) -> bytes:
        started_at = time.monotonic()
        try:
            raw = response.read()
        except Exception as error:
            self._log_http_stage_failure(
                label=label,
                endpoint=endpoint,
                stage="response-body-read",
                started_at=started_at,
                error=error,
            )
            raise
        elapsed_ms = int((time.monotonic() - started_at) * 1000)
        debug_print(f"[*] {label} transport: response body read in {elapsed_ms} ms (bytes={len(raw)}).")
        return raw

    def _log_http_stage_failure(
        self,
        label: str,
        endpoint: str,
        stage: str,
        started_at: float,
        error: Exception,
    ) -> None:
        elapsed_ms = int((time.monotonic() - started_at) * 1000)
        detail = self._describe_http_failure_stage(stage, error)
        debug_print(
            f"[!] {label} transport: failure during {detail} after {elapsed_ms} ms for {endpoint}: {error}"
        )

    def _describe_http_failure_stage(self, stage: str, error: Exception) -> str:
        reason = getattr(error, "reason", error)
        if stage == "response-body-read":
            if isinstance(reason, (TimeoutError, socket.timeout)):
                return "response body read timeout"
            return "response body read"
        if stage == "response-headers":
            if isinstance(reason, (TimeoutError, socket.timeout)):
                return "response header wait timeout"
            return "response headers"
        if stage == "request-send":
            if isinstance(reason, (TimeoutError, socket.timeout)):
                return "request write timeout"
            return "request send"
        if stage == "connect/tls":
            if isinstance(reason, socket.gaierror):
                return "DNS resolution"
            if isinstance(reason, ssl.SSLError):
                return "TLS handshake/verification"
            if isinstance(reason, ConnectionRefusedError):
                return "TCP connect"
            if isinstance(reason, (TimeoutError, socket.timeout)):
                return "connect/TLS timeout"
            return "connect/TLS"
        if isinstance(reason, socket.gaierror):
            return "DNS resolution"
        if isinstance(reason, ssl.SSLError):
            return "TLS handshake/verification"
        if isinstance(reason, ConnectionRefusedError):
            return "TCP connect"
        if isinstance(reason, (TimeoutError, socket.timeout)):
            return "connect/TLS/header wait timeout"
        return "connect/TLS/response headers"

    def _raise_for_execution_status(self, response: dict, endpoint: str) -> None:
        header = response.get("header")
        if isinstance(header, dict) is False:
            return

        execution = header.get("functionExecutionStatus")
        if isinstance(execution, dict) is False:
            return

        status = str(execution.get("status", "")).strip()
        if len(status) == 0:
            return
        if status.lower() == "executed-success":
            return
        if status.lower() == "success":
            return

        detail = execution.get("statusCodeData")
        if isinstance(detail, dict):
            subject_code = self._string_field(detail, "subjectCode").strip()
            reason_code = self._string_field(detail, "reasonCode").strip()
            message = self._string_field(detail, "message")
            fragments = []
            if len(subject_code) > 0:
                fragments.append(f"subjectCode={subject_code}")
            if len(reason_code) > 0:
                fragments.append(f"reasonCode={reason_code}")
            if len(message) > 0:
                fragments.append(message)
            if len(fragments) > 0:
                raise Es9StatusError(f"ES9 operation failed for {endpoint}: {status} ({', '.join(fragments)})",
                                     endpoint=endpoint, status=status, subject_code=subject_code,
                                     reason_code=reason_code, detail=message)

        raise Es9StatusError(f"ES9 operation failed for {endpoint}: {status}", endpoint=endpoint, status=status)

    def _string_field(self, payload: dict, key: str, default: str = "") -> str:
        value = payload.get(key, default)
        if value is None:
            return default
        if isinstance(value, str):
            return value
        return str(value)

    def _first_string_field(self, payload: dict, *keys: str) -> str:
        for key in keys:
            value = self._string_field(payload, key)
            if len(value) > 0:
                return value
        return ""

    def _list_of_strings_field(self, payload: dict, *keys: str) -> list:
        for key in keys:
            value = payload.get(key)
            if isinstance(value, list):
                out = []
                for item in value:
                    if item is None:
                        continue
                    text = str(item).strip()
                    if len(text) == 0:
                        continue
                    out.append(text)
                if len(out) > 0:
                    return out
        return []

    def _bool_field(self, payload: dict, key: str, default: bool = False) -> bool:
        value = payload.get(key, default)
        if isinstance(value, bool):
            return value
        if isinstance(value, str):
            normalized = value.strip().lower()
            if normalized in ["true", "1", "yes"]:
                return True
            if normalized in ["false", "0", "no"]:
                return False
        return bool(value)

    def _int_field(self, payload: dict, key: str, default: int = 0) -> int:
        value = payload.get(key, default)
        if isinstance(value, int):
            return value
        if isinstance(value, str):
            try:
                return int(value.strip())
            except ValueError:
                return default
        return default

    def _eim_result_code_field(self, payload: dict):
        direct_code = payload.get("eimResultCode")
        if isinstance(direct_code, int):
            return direct_code
        if isinstance(direct_code, str):
            try:
                return int(direct_code.strip())
            except ValueError:
                pass
        for wrapper in ("body", "data", "getEimPackageResponse", "getEimPackageOk"):
            wrapped = payload.get(wrapper)
            if isinstance(wrapped, dict) is False:
                continue
            wrapped_code = self._eim_result_code_field(wrapped)
            if wrapped_code is not None:
                return wrapped_code
        return None

    def _normalize_poll_base_url(self, eim_fqdn: str) -> str:
        normalized = str(eim_fqdn).strip()
        if len(normalized) == 0:
            raise ValueError("eIM FQDN is empty")
        if normalized.startswith("http://") or normalized.startswith("https://"):
            return normalized.rstrip("/")
        return "https://" + normalized.rstrip("/")

    def _resolve_eim_base_url(self, eim_fqdn: str) -> str:
        configured = self._eim_base_url.strip()
        if len(configured) > 0:
            return self._normalize_poll_base_url(configured)
        local = local_eim_service_route(eim_fqdn)
        if len(local) > 0:
            debug_print(f"[*] eIM {eim_fqdn}: answered by the running Local eIM service at {local}.")
            return local
        return self._normalize_poll_base_url(eim_fqdn)

    def _normalized_eim_http_path(self) -> str:
        path = self._eim_http_path.strip()
        if len(path) == 0:
            raise ValueError("EIM_HTTP_PATH is empty.")
        if path.startswith("/") is False:
            path = "/" + path
        return path

    def _normalized_rest_create_path(self) -> str:
        path = self._eim_rest_create_path.strip()
        if len(path) == 0:
            raise ValueError("EIM_REST_CREATE_PATH is empty.")
        if path.startswith("/") is False:
            path = "/" + path
        return path

    def _load_es9_ca_lookup(self) -> dict:
        """Read the host lookup: the Workspace copy, else one learnt in SCP11/live before, else a shipped one.

        The first entry learnt afterwards writes the whole lookup, older
        entries included, to the Workspace copy; the older file is left as it
        is, and the bundle paths it names (relative to the runtime root) still
        resolve.
        """
        candidates = [self._es9_ca_lookup_path]
        legacy_dir = str(getattr(self, "_legacy_module_dir", "") or "")
        if len(legacy_dir) > 0:
            candidates.append(os.path.join(legacy_dir, "es9_ca_lookup.json"))
        candidates.append(runtime_bundle_path("SCP11", "live", "es9_ca_lookup.json"))
        for candidate in candidates:
            if os.path.isfile(candidate) is False:
                continue
            try:
                with open(candidate, "r", encoding="utf-8") as lookup_file:
                    decoded = json.load(lookup_file)
            except Exception:
                return {}
            if isinstance(decoded, dict) is False:
                return {}
            return decoded
        return {}

    def _write_es9_ca_lookup(self) -> None:
        with open(self._es9_ca_lookup_path, "w", encoding="utf-8") as lookup_file:
            json.dump(self._dynamic_ca_lookup, lookup_file, indent=2, sort_keys=True)
            lookup_file.write("\n")

    def _endpoint_hostname_and_port(self, endpoint: str) -> tuple[str, int]:
        parsed = urlparse(endpoint)
        hostname = parsed.hostname or ""
        port = parsed.port or 443
        return hostname.strip().lower(), port

    def _build_ssl_context_for_endpoint(
        self,
        endpoint: str,
        trust_hint_ci_pkid: str = "",
        use_configured_ca_bundle: bool = True,
        log_label: str = "ES9",
    ) -> ssl.SSLContext | None:
        if endpoint.lower().startswith("https://") is False:
            return None
        if self._verify_tls is False:
            return create_insecure_context(caller=f"SCP11.live.es9_client/{log_label}")
        preferred_bundle = self._preferred_ca_bundle_for_endpoint(
            endpoint,
            trust_hint_ci_pkid,
            use_configured_ca_bundle=use_configured_ca_bundle,
        )
        if len(preferred_bundle) > 0:
            debug_print(f"[*] {log_label} TLS trust bundle selected: {preferred_bundle}")
            return self._create_default_context_with_bundle(preferred_bundle)
        return ssl.create_default_context()

    def _preferred_ca_bundle_for_endpoint(
        self,
        endpoint: str,
        trust_hint_ci_pkid: str = "",
        use_configured_ca_bundle: bool = True,
    ) -> str:
        configured = self._ca_bundle_path.strip()
        if use_configured_ca_bundle and len(configured) > 0:
            # A configured anchor that has gone missing used to fall through
            # to the per-host entry or the system store, so the operator kept
            # believing traffic was pinned to their bundle while it ran on
            # whatever else verified. The provider chain check already refuses
            # the same path (FileNotFoundError out of
            # verify_certificate_against_ca_bundle); this makes the transport
            # agree instead of quietly substituting a different trust root.
            if os.path.exists(configured) is False:
                raise RuntimeError(
                    f"Configured CA bundle not found: {configured}. Point "
                    "ES9_CA_BUNDLE_PATH (console: SET-ES9-CA) at an existing "
                    "PEM, or clear it with SET-ES9-CA NONE."
                )
            return configured
        hostname, _ = self._endpoint_hostname_and_port(endpoint)
        if len(hostname) == 0:
            return ""
        entry = self._dynamic_ca_lookup.get(hostname)
        if isinstance(entry, dict):
            resolved = self._resolve_lookup_bundle_path(str(entry.get("selected_ca_bundle", "")).strip())
            if len(resolved) > 0:
                return resolved
        normalized_hint = trust_hint_ci_pkid.strip().upper()
        if len(normalized_hint) == 0:
            return ""
        for lookup_entry in self._dynamic_ca_lookup.values():
            if isinstance(lookup_entry, dict) is False:
                continue
            if str(lookup_entry.get("euicc_ci_pkid_hint", "")).strip().upper() != normalized_hint:
                continue
            resolved = self._resolve_lookup_bundle_path(str(lookup_entry.get("selected_ca_bundle", "")).strip())
            if len(resolved) > 0:
                return resolved
        return ""

    def _resolve_dynamic_ca_bundle_for_endpoint(
        self,
        endpoint: str,
        trust_hint_ci_pkid: str,
        initial_error: Exception,
    ) -> str:
        if self._verify_tls is False:
            return ""
        if self._is_tls_verification_error(initial_error) is False:
            return ""
        if verify_certificate_against_ca_bundle is None:
            return ""
        hostname, port = self._endpoint_hostname_and_port(endpoint)
        if len(hostname) == 0:
            return ""
        try:
            chain_der = self._fetch_server_certificate_chain_der(hostname, port)
            if len(chain_der) == 0:
                return ""
            leaf_der = chain_der[0]
            leaf_certificate = crypto_x509.load_der_x509_certificate(leaf_der)
        except Exception as error:
            print(f"[*] ES9 dynamic TLS discovery failed to fetch server certificate: {error}")
            return ""
        candidates = self._candidate_ca_bundle_paths(trust_hint_ci_pkid)
        for candidate_path in candidates:
            try:
                matched_subject = verify_certificate_against_ca_bundle(leaf_der, candidate_path)
            except Exception:
                continue
            if len(matched_subject) == 0:
                # The helper returns "" rather than raising when pySim is
                # absent, so an empty subject means no chain check ran and
                # the candidate has not actually been vouched for.
                continue
            if self._bundle_verifies_tls_handshake(endpoint, candidate_path, log_label="ES9") is False:
                continue
            self._remember_dynamic_ca_bundle(
                hostname=hostname,
                candidate_path=candidate_path,
                leaf_certificate=leaf_certificate,
                matched_subject=matched_subject,
                trust_hint_ci_pkid=trust_hint_ci_pkid,
            )
            print(f"[+] ES9 dynamic TLS trust resolved for {hostname}: {candidate_path}")
            return candidate_path
        presented_chain_bundle, presented_chain_paths = self._persist_presented_chain_bundle(
            hostname=hostname,
            chain_der=chain_der,
            leaf_certificate=leaf_certificate,
            trust_hint_ci_pkid=trust_hint_ci_pkid,
        )
        if len(presented_chain_bundle) > 0:
            try:
                matched_subject = verify_certificate_against_ca_bundle(leaf_der, presented_chain_bundle)
            except Exception:
                matched_subject = ""
            # Without a chain match the handshake probe is the only gate, and
            # it is tautological for a bundle built from the endpoint's own
            # chain. Fall through to the leaf branch, which is the documented
            # route for a chain that cannot be validated.
            if len(matched_subject) == 0:
                presented_chain_bundle = ""
            elif self._bundle_verifies_tls_handshake(endpoint, presented_chain_bundle, log_label="ES9") is False:
                presented_chain_bundle = ""
            else:
                self._remember_dynamic_ca_bundle(
                    hostname=hostname,
                    candidate_path=presented_chain_bundle,
                    leaf_certificate=leaf_certificate,
                    matched_subject=matched_subject,
                    trust_hint_ci_pkid=trust_hint_ci_pkid,
                    chain_paths=presented_chain_paths,
                    note=(
                        "Auto-resolved by trusting the live TLS chain presented by the endpoint "
                        "and persisting it as a reusable local CA bundle."
                    ),
                )
                print(f"[+] ES9 dynamic TLS trust persisted from live chain for {hostname}: {presented_chain_bundle}")
                return presented_chain_bundle
        presented_leaf_bundle = self._persist_presented_leaf_bundle(
            hostname=hostname,
            leaf_certificate=leaf_certificate,
        )
        if len(presented_leaf_bundle) > 0:
            try:
                matched_subject = verify_certificate_against_ca_bundle(leaf_der, presented_leaf_bundle)
            except Exception:
                matched_subject = ""
            if self._bundle_verifies_tls_handshake(endpoint, presented_leaf_bundle, log_label="ES9"):
                self._remember_dynamic_ca_bundle(
                    hostname=hostname,
                    candidate_path=presented_leaf_bundle,
                    leaf_certificate=leaf_certificate,
                    matched_subject=matched_subject,
                    trust_hint_ci_pkid=trust_hint_ci_pkid,
                    note=(
                        "Auto-resolved by trusting the live TLS leaf certificate presented by "
                        "the endpoint after issuer-chain validation could not be completed."
                    ),
                )
                print(
                    "[+] ES9 dynamic TLS trust persisted from live leaf certificate for "
                    f"{hostname}: {presented_leaf_bundle}"
                )
                return presented_leaf_bundle
        print(
            "[*] ES9 dynamic TLS discovery could not find a matching local CA bundle "
            f"for {hostname} (hint={trust_hint_ci_pkid or 'none'})."
        )
        return ""

    def _candidate_ca_bundle_paths(self, trust_hint_ci_pkid: str) -> list[str]:
        normalized_hint = trust_hint_ci_pkid.strip().upper()
        scored_candidates = []
        seen_paths = set()

        def add_candidate(path: str) -> None:
            """Add a retry candidate to the internal candidate list for the session-retry ladder."""
            normalized_path = self._resolve_lookup_bundle_path(path)
            if len(normalized_path) == 0:
                return
            if normalized_path in seen_paths:
                return
            certificate_info = self._load_pem_certificate_info(normalized_path)
            if certificate_info is None:
                return
            priority = 100
            if certificate_info["is_ca"]:
                priority -= 20
            if "CI" in os.path.basename(normalized_path).upper():
                priority -= 10
            if len(normalized_hint) > 0 and certificate_info["subject_key_identifier"] == normalized_hint:
                priority -= 80
            scored_candidates.append((priority, normalized_path))
            seen_paths.add(normalized_path)

        if len(self._ca_bundle_path.strip()) > 0:
            add_candidate(self._ca_bundle_path)

        for lookup_entry in self._dynamic_ca_lookup.values():
            if isinstance(lookup_entry, dict) is False:
                continue
            add_candidate(str(lookup_entry.get("selected_ca_bundle", "")).strip())

        for current_root, dir_names, file_names in os.walk(self._workspace_root):
            dir_names[:] = [
                name for name in dir_names
                if name not in {".git", ".venv", "__pycache__", "node_modules"}
            ]
            for file_name in file_names:
                if file_name.lower().endswith(".pem") is False:
                    continue
                upper_name = file_name.upper()
                if upper_name.startswith("SK_") or upper_name.startswith("PK_"):
                    continue
                if "CERT" not in upper_name and "CA" not in upper_name:
                    continue
                add_candidate(os.path.join(current_root, file_name))

        scored_candidates.sort(key=lambda item: (item[0], item[1]))
        return [path for _, path in scored_candidates]

    def _build_dynamic_validation_bundle(
        self,
        certificate_der: bytes,
        hostname: str,
        trust_hint_ci_pkid: str,
    ) -> str:
        try:
            leaf_certificate = crypto_x509.load_der_x509_certificate(certificate_der)
        except Exception:
            return ""

        chain_infos = self._build_candidate_certificate_chain(
            leaf_certificate,
            trust_hint_ci_pkid=trust_hint_ci_pkid,
        )
        if len(chain_infos) == 0:
            print(
                "[*] ES9 provider certificate validation could not locate a local "
                f"intermediate/root chain for {hostname}."
            )
            return ""

        bundle_path = self._write_dynamic_validation_bundle(
            leaf_certificate,
            chain_infos,
            hostname=hostname,
        )
        if len(bundle_path) == 0:
            return ""
        self._remember_provider_validation_bundle(
            hostname=hostname,
            bundle_path=bundle_path,
            chain_infos=chain_infos,
            leaf_certificate=leaf_certificate,
            trust_hint_ci_pkid=trust_hint_ci_pkid,
        )
        print(f"[+] ES9 provider certificate validation bundle resolved for {hostname}: {bundle_path}")
        return bundle_path

    def _build_candidate_certificate_chain(
        self,
        leaf_certificate: crypto_x509.Certificate,
        trust_hint_ci_pkid: str,
    ) -> list[dict]:
        candidates = self._candidate_certificate_infos(trust_hint_ci_pkid)
        normalized_hint = trust_hint_ci_pkid.strip().upper()
        chain = []
        seen_paths = set()
        current_authority_key_id = self._certificate_authority_key_identifier(leaf_certificate)
        depth = 0

        while len(current_authority_key_id) > 0 and depth < 6:
            matches = []
            for candidate in candidates:
                if candidate["subject_key_identifier"] != current_authority_key_id:
                    continue
                score = 100
                if candidate["is_ca"]:
                    score -= 20
                if candidate["self_signed"]:
                    score += 5
                if len(normalized_hint) > 0 and candidate["subject_key_identifier"] == normalized_hint:
                    score -= 40
                matches.append((score, candidate))
            if len(matches) == 0:
                break
            matches.sort(key=lambda item: (item[0], item[1]["path"]))
            next_candidate = matches[0][1]
            chain_key = (next_candidate["path"], next_candidate["subject_key_identifier"])
            if chain_key in seen_paths:
                break
            chain.append(next_candidate)
            seen_paths.add(chain_key)
            if next_candidate["self_signed"]:
                break
            next_authority_key_id = next_candidate["authority_key_identifier"]
            if len(next_authority_key_id) == 0:
                break
            if next_authority_key_id == next_candidate["subject_key_identifier"]:
                break
            current_authority_key_id = next_authority_key_id
            depth += 1

        return chain

    def _candidate_certificate_infos(self, trust_hint_ci_pkid: str) -> list[dict]:
        candidate_paths = self._candidate_ca_bundle_paths(trust_hint_ci_pkid)
        infos = []
        seen = set()
        for candidate_path in candidate_paths:
            for certificate_info in self._load_pem_certificate_infos(candidate_path):
                key = (
                    certificate_info["path"],
                    certificate_info["subject_key_identifier"],
                    certificate_info["subject_name"],
                )
                if key in seen:
                    continue
                seen.add(key)
                infos.append(certificate_info)
        return infos
    def _write_dynamic_validation_bundle(
        self,
        leaf_certificate: crypto_x509.Certificate,
        chain_infos: list[dict],
        hostname: str,
    ) -> str:
        fingerprint = leaf_certificate.fingerprint(hashes.SHA256()).hex().upper()
        target_dir = os.path.join(self._module_dir, "dynamic_ca")
        os.makedirs(target_dir, exist_ok=True)
        safe_hostname = hostname.replace(".", "_")
        bundle_path = os.path.join(target_dir, f"{safe_hostname}_{fingerprint[:16]}.pem")
        seen_pem_blobs = set()
        with open(bundle_path, "wb") as bundle_file:
            for chain_info in chain_infos:
                pem_data = chain_info["pem_data"]
                if pem_data in seen_pem_blobs:
                    continue
                bundle_file.write(pem_data)
                if pem_data.endswith(b"\n") is False:
                    bundle_file.write(b"\n")
                seen_pem_blobs.add(pem_data)
        return bundle_path

    def _load_pem_certificate_info(self, path: str) -> dict | None:
        """Describe the trust anchor of a PEM file: its self-signed CA, else its first CA, else its first certificate."""
        infos = self._load_pem_certificate_infos(path)
        if len(infos) == 0:
            return None
        for predicate in (lambda info: info["is_ca"] and info["self_signed"], lambda info: info["is_ca"]):
            for info in infos:
                if predicate(info):
                    return info
        return infos[0]

    def _load_pem_certificate_infos(self, path: str) -> list[dict]:
        """Describe every certificate of a PEM file; a bundle holds a chain."""
        try:
            with open(path, "rb") as pem_file:
                pem_data = pem_file.read()
        except OSError:
            return []
        begin_marker = b"-----BEGIN CERTIFICATE-----"
        end_marker = b"-----END CERTIFICATE-----"
        infos: list[dict] = []
        for segment in pem_data.split(end_marker):
            if begin_marker not in segment:
                continue
            block = segment[segment.index(begin_marker):].strip() + b"\n" + end_marker + b"\n"
            try:
                with suppress_noisy_crypto_warnings():
                    certificate = crypto_x509.load_pem_x509_certificate(block)
            except Exception:
                continue
            infos.append(self._describe_certificate(path, certificate, block))
        return infos

    def _describe_certificate(self, path: str, certificate: crypto_x509.Certificate, pem_data: bytes) -> dict:
        try:
            ski_extension = certificate.extensions.get_extension_for_class(crypto_x509.SubjectKeyIdentifier)
            subject_key_identifier = ski_extension.value.digest.hex().upper()
        except crypto_x509.ExtensionNotFound:
            subject_key_identifier = ""

        try:
            basic_constraints = certificate.extensions.get_extension_for_class(crypto_x509.BasicConstraints)
            is_ca = bool(basic_constraints.value.ca)
        except crypto_x509.ExtensionNotFound:
            is_ca = False

        authority_key_identifier = self._certificate_authority_key_identifier(certificate)
        subject_name = certificate.subject.rfc4514_string()
        issuer_name = certificate.issuer.rfc4514_string()

        return {
            "path": path,
            "certificate": certificate,
            "pem_data": pem_data,
            "subject_key_identifier": subject_key_identifier,
            "authority_key_identifier": authority_key_identifier,
            "is_ca": is_ca,
            "subject_name": subject_name,
            "issuer_name": issuer_name,
            "self_signed": subject_name == issuer_name,
        }

    def _resolve_lookup_bundle_path(self, path: str) -> str:
        normalized = path.strip()
        if len(normalized) == 0:
            return ""
        if os.path.isabs(normalized):
            return normalized if os.path.exists(normalized) else ""
        workspace_candidate = os.path.join(self._workspace_root, normalized)
        if os.path.exists(workspace_candidate):
            return workspace_candidate
        module_candidate = os.path.join(self._module_dir, normalized)
        if os.path.exists(module_candidate):
            return module_candidate
        legacy_dir = str(getattr(self, "_legacy_module_dir", "") or "")
        if len(legacy_dir) > 0:
            legacy_candidate = os.path.join(legacy_dir, normalized)
            if os.path.exists(legacy_candidate):
                return legacy_candidate
        return ""

    def _create_default_context_with_bundle(self, bundle_path: str) -> ssl.SSLContext:
        context = ssl.create_default_context(cafile=bundle_path)
        if hasattr(ssl, "VERIFY_X509_PARTIAL_CHAIN"):
            context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
        return context

    def _bundle_verifies_tls_handshake(
        self,
        endpoint: str,
        bundle_path: str,
        log_label: str = "ES9",
    ) -> bool:
        hostname, port = self._endpoint_hostname_and_port(endpoint)
        if len(hostname) == 0:
            return False
        try:
            context = self._create_default_context_with_bundle(bundle_path)
            with socket.create_connection((hostname, port), timeout=self._timeout_seconds) as connection:
                with context.wrap_socket(connection, server_hostname=hostname):
                    return True
        except Exception as error:
            print(
                f"[*] {log_label} dynamic TLS bundle rejected by OpenSSL for "
                f"{hostname}: {error}"
            )
            return False

    def _remember_dynamic_ca_bundle(
        self,
        hostname: str,
        candidate_path: str,
        leaf_certificate: crypto_x509.Certificate,
        matched_subject: str,
        trust_hint_ci_pkid: str,
        chain_paths: list[str] | None = None,
        note: str = "",
    ) -> None:
        relative_candidate = os.path.relpath(candidate_path, self._workspace_root)
        note_text = note.strip()
        if len(note_text) == 0:
            note_text = "Auto-resolved by verifying the live SM-DP+ TLS leaf certificate against locally available PEM certificates."
        entry = {
            "selected_ca_bundle": relative_candidate,
            "subject": matched_subject,
            "issuer": leaf_certificate.issuer.rfc4514_string(),
            "leaf_subject": leaf_certificate.subject.rfc4514_string(),
            "sha256_fingerprint": leaf_certificate.fingerprint(hashes.SHA256()).hex().upper(),
            "euicc_ci_pkid_hint": trust_hint_ci_pkid.strip().upper(),
            "notes": [
                note_text,
            ],
        }
        if isinstance(chain_paths, list) and len(chain_paths) > 0:
            entry["selected_ca_chain"] = [
                os.path.relpath(chain_path, self._workspace_root) for chain_path in chain_paths
            ]
        self._dynamic_ca_lookup[hostname] = entry
        self._write_es9_ca_lookup()

    def _remember_provider_validation_bundle(
        self,
        hostname: str,
        bundle_path: str,
        chain_infos: list[dict],
        leaf_certificate: crypto_x509.Certificate,
        trust_hint_ci_pkid: str,
    ) -> None:
        existing_entry = self._dynamic_ca_lookup.get(hostname)
        if isinstance(existing_entry, dict) is False:
            existing_entry = {}
        existing_entry["provider_validation_bundle"] = os.path.relpath(bundle_path, self._workspace_root)
        existing_entry["provider_validation_chain"] = [
            os.path.relpath(chain_info["path"], self._workspace_root) for chain_info in chain_infos
        ]
        existing_entry["provider_validation_leaf_subject"] = leaf_certificate.subject.rfc4514_string()
        existing_entry["provider_validation_leaf_issuer"] = leaf_certificate.issuer.rfc4514_string()
        existing_entry["provider_validation_leaf_fingerprint"] = (
            leaf_certificate.fingerprint(hashes.SHA256()).hex().upper()
        )
        if len(trust_hint_ci_pkid.strip()) > 0:
            existing_entry["euicc_ci_pkid_hint"] = trust_hint_ci_pkid.strip().upper()
        notes = existing_entry.get("notes", [])
        if isinstance(notes, list) is False:
            notes = []
        dynamic_note = (
            "Provider certificate validation bundle is auto-built from locally available PEM certificates "
            "using AKI/SKI chain matching."
        )
        if dynamic_note not in notes:
            notes.append(dynamic_note)
        existing_entry["notes"] = notes
        self._dynamic_ca_lookup[hostname] = existing_entry
        self._write_es9_ca_lookup()

    def _certificate_authority_key_identifier(self, certificate: crypto_x509.Certificate) -> str:
        try:
            authority_extension = certificate.extensions.get_extension_for_class(
                crypto_x509.AuthorityKeyIdentifier
            )
        except crypto_x509.ExtensionNotFound:
            return ""
        key_identifier = authority_extension.value.key_identifier
        if key_identifier is None:
            return ""
        return bytes(key_identifier).hex().upper()

    def _is_tls_verification_error(self, error: Exception) -> bool:
        reason = getattr(error, "reason", None)
        if isinstance(reason, ssl.SSLCertVerificationError):
            return True
        if isinstance(error, ssl.SSLCertVerificationError):
            return True
        return "certificate verify failed" in str(error).lower()

    def _should_retry_with_pinned_tls(
        self,
        error: Exception,
        endpoint: str,
        pinned_tls_public_key_data: bytes,
    ) -> bool:
        if endpoint.lower().startswith("https://") is False:
            return False
        if self._verify_tls is False:
            return False
        if len(pinned_tls_public_key_data) == 0:
            return False
        reason = getattr(error, "reason", None)
        if isinstance(reason, ssl.SSLCertVerificationError):
            return True
        if isinstance(error, ssl.SSLCertVerificationError):
            return True
        error_text = str(error).lower()
        if "certificate verify failed" in error_text:
            return True
        return False

    def _build_pinned_tls_context(
        self,
        endpoint: str,
        pinned_tls_public_key_data: bytes,
    ) -> ssl.SSLContext:
        parsed = urlparse(endpoint)
        hostname = parsed.hostname
        port = parsed.port
        if hostname is None or len(hostname.strip()) == 0:
            raise IOError(f"Cannot validate pinned TLS public key without hostname: {endpoint}")
        if port is None:
            port = 443

        cert_der = self._fetch_server_certificate_der(hostname, port)
        certificate = crypto_x509.load_der_x509_certificate(cert_der)
        presented_spki = certificate.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        if presented_spki != pinned_tls_public_key_data:
            raise PinnedTlsMismatchError(
                f"Pinned TLS public key mismatch for eIM endpoint {endpoint}."
            )
        if self._certificate_matches_hostname(certificate, hostname) is False:
            raise IOError(f"eIM TLS certificate does not match hostname {hostname}.")

        context = ssl.create_default_context()
        certificate_pem = certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")
        context.load_verify_locations(cadata=certificate_pem)
        if hasattr(ssl, "VERIFY_X509_PARTIAL_CHAIN"):
            context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
        return context

    def _fetch_server_certificate_der(self, hostname: str, port: int) -> bytes:
        chain_der = self._fetch_server_certificate_chain_der(hostname, port)
        if len(chain_der) == 0:
            return b""
        return chain_der[0]

    def _fetch_server_certificate_chain_der(self, hostname: str, port: int) -> list[bytes]:
        context = create_introspection_context(caller="SCP11.live.es9_client/fetch_server_chain")
        with socket.create_connection((hostname, port), timeout=self._timeout_seconds) as connection:
            with context.wrap_socket(connection, server_hostname=hostname) as tls_socket:
                get_chain = getattr(tls_socket, "get_unverified_chain", None)
                if callable(get_chain):
                    try:
                        chain = get_chain()
                    except Exception:
                        chain = []
                    normalized_chain = self._normalize_certificate_chain(chain)
                    if len(normalized_chain) > 0:
                        return normalized_chain
                leaf_der = tls_socket.getpeercert(binary_form=True)
                if isinstance(leaf_der, bytes) and len(leaf_der) > 0:
                    return [leaf_der]
                return []

    def _normalize_certificate_chain(self, chain: object) -> list[bytes]:
        if isinstance(chain, (list, tuple)) is False:
            return []
        normalized = []
        seen = set()
        for item in chain:
            if isinstance(item, bytes):
                cert_der = item
            else:
                public_bytes = getattr(item, "public_bytes", None)
                if callable(public_bytes) is False:
                    continue
                try:
                    cert_der = public_bytes()
                except TypeError:
                    try:
                        cert_der = public_bytes(serialization.Encoding.DER)
                    except Exception:
                        continue
                except Exception:
                    continue
            if isinstance(cert_der, bytes) is False or len(cert_der) == 0:
                continue
            fingerprint = hashes.Hash(hashes.SHA256())
            fingerprint.update(cert_der)
            digest = fingerprint.finalize()
            if digest in seen:
                continue
            seen.add(digest)
            normalized.append(cert_der)
        return normalized

    def _persist_presented_chain_bundle(
        self,
        hostname: str,
        chain_der: list[bytes],
        leaf_certificate: crypto_x509.Certificate,
        trust_hint_ci_pkid: str,
    ) -> tuple[str, list[str]]:
        if len(chain_der) <= 1:
            return "", []
        target_dir = os.path.join(self._module_dir, "dynamic_ca")
        os.makedirs(target_dir, exist_ok=True)
        safe_hostname = hostname.replace(".", "_")
        fingerprint = leaf_certificate.fingerprint(hashes.SHA256()).hex().upper()
        bundle_path = os.path.join(target_dir, f"{safe_hostname}_{fingerprint[:16]}_auto_ca_bundle.pem")
        seen_pem_blobs = set()
        chain_to_persist = chain_der[1:]
        written_chain_paths = []
        with open(bundle_path, "wb") as bundle_file:
            for cert_index, cert_der in enumerate(chain_to_persist, start=1):
                try:
                    certificate = crypto_x509.load_der_x509_certificate(cert_der)
                except Exception:
                    continue
                pem_data = certificate.public_bytes(serialization.Encoding.PEM)
                if pem_data in seen_pem_blobs:
                    continue
                cert_fingerprint = certificate.fingerprint(hashes.SHA256()).hex().upper()
                cert_role = "ca"
                if certificate.subject == certificate.issuer:
                    cert_role = "root"
                cert_path = os.path.join(
                    target_dir,
                    f"{safe_hostname}_{cert_role}_{cert_fingerprint[:16]}.pem",
                )
                with open(cert_path, "wb") as cert_file:
                    cert_file.write(pem_data)
                    if pem_data.endswith(b"\n") is False:
                        cert_file.write(b"\n")
                bundle_file.write(pem_data)
                if pem_data.endswith(b"\n") is False:
                    bundle_file.write(b"\n")
                seen_pem_blobs.add(pem_data)
                written_chain_paths.append(cert_path)
        if os.path.exists(bundle_path) is False:
            return "", []
        if os.path.getsize(bundle_path) == 0:
            return "", []
        return bundle_path, written_chain_paths

    def _persist_presented_leaf_bundle(
        self,
        hostname: str,
        leaf_certificate: crypto_x509.Certificate,
    ) -> str:
        target_dir = os.path.join(self._module_dir, "dynamic_ca")
        os.makedirs(target_dir, exist_ok=True)
        safe_hostname = hostname.replace(".", "_")
        fingerprint = leaf_certificate.fingerprint(hashes.SHA256()).hex().upper()
        bundle_path = os.path.join(
            target_dir,
            f"{safe_hostname}_{fingerprint[:16]}_auto_leaf_bundle.pem",
        )
        pem_data = leaf_certificate.public_bytes(serialization.Encoding.PEM)
        with open(bundle_path, "wb") as bundle_file:
            bundle_file.write(pem_data)
            if pem_data.endswith(b"\n") is False:
                bundle_file.write(b"\n")
        if os.path.exists(bundle_path) is False:
            return ""
        if os.path.getsize(bundle_path) == 0:
            return ""
        return bundle_path

    def _certificate_matches_hostname(self, certificate: crypto_x509.Certificate, hostname: str) -> bool:
        try:
            san_extension = certificate.extensions.get_extension_for_class(crypto_x509.SubjectAlternativeName)
            dns_names = san_extension.value.get_values_for_type(crypto_x509.DNSName)
        except crypto_x509.ExtensionNotFound:
            dns_names = []

        for dns_name in dns_names:
            if self._hostname_matches_pattern(hostname, dns_name):
                return True

        if len(dns_names) > 0:
            return False

        common_names = certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        for common_name in common_names:
            if self._hostname_matches_pattern(hostname, common_name.value):
                return True
        return False

    def _hostname_matches_pattern(self, hostname: str, pattern: str) -> bool:
        normalized_host = hostname.strip().lower()
        normalized_pattern = pattern.strip().lower()
        if normalized_host == normalized_pattern:
            return True
        if normalized_pattern.startswith("*.") is False:
            return False
        suffix = normalized_pattern[1:]
        if normalized_host.endswith(suffix) is False:
            return False
        host_labels = normalized_host.split(".")
        pattern_labels = normalized_pattern.split(".")
        return len(host_labels) == len(pattern_labels)
