# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

import base64
import datetime
import io
import importlib.util
import os
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

MAIN_WRAPPER_PATH = Path(__file__).resolve().parent.parent / "main" / "main.py"
MAIN_WRAPPER_SPEC = importlib.util.spec_from_file_location(
    "live_split_main_wrapper",
    MAIN_WRAPPER_PATH,
)
assert MAIN_WRAPPER_SPEC is not None
assert MAIN_WRAPPER_SPEC.loader is not None
main_wrapper = importlib.util.module_from_spec(MAIN_WRAPPER_SPEC)
sys.modules[MAIN_WRAPPER_SPEC.name] = main_wrapper
MAIN_WRAPPER_SPEC.loader.exec_module(main_wrapper)
# The stubs installed above must be in sys.modules before the modules
# under test import their smart-card dependencies.
import SCP11.live.main as scp11_live_main  # noqa: E402
from SCP11.live.config import SGPConfig as LiveConfig  # noqa: E402
from SCP11.live.es9_client import Es9LikeClient  # noqa: E402
from SCP11.live.models import EimPollRequest  # noqa: E402
from SCP11.eim_packages import parse_eim_package  # noqa: E402
from SCP11.live.orchestrator import SGP22Orchestrator  # noqa: E402
from SCP11.test.config import SGPConfig as RelayTestConfig  # noqa: E402
from SCP11.transport import set_apdu_trace_note_renderer  # noqa: E402
from yggdrasim_common.process_debug import GLOBAL_DEBUG_ENV  # noqa: E402


def encode_der_length(value: int) -> bytes:
    if value < 0x80:
        return bytes([value])
    if value <= 0xFF:
        return bytes([0x81, value])
    return bytes([0x82, (value >> 8) & 0xFF, value & 0xFF])


def wrap_tlv(tag_hex: str, value: bytes) -> bytes:
    tag_bytes = bytes.fromhex(tag_hex)
    return tag_bytes + encode_der_length(len(value)) + value


def _euicc_package_result_entry(seq_number: int) -> bytes:
    """One SGP.32 §2.11.2.1 EuiccPackageResult carrying ``seqNumber [3]``."""
    result_data_signed = wrap_tlv(
        "30",
        b"".join(
            [
                wrap_tlv("80", b"manager-1"),
                wrap_tlv("81", b"\x01"),
                wrap_tlv("83", bytes([seq_number])),
                wrap_tlv("30", b""),
            ]
        ),
    )
    signed = wrap_tlv("A0", result_data_signed + wrap_tlv("5F37", bytes([seq_number]) * 64))
    return wrap_tlv("BF51", signed)


def build_self_signed_cert_der(common_name: str = "rsp.example.com") -> bytes:
    private_key = ec.generate_private_key(ec.SECP256R1())
    name = crypto_x509.Name(
        [
            crypto_x509.NameAttribute(NameOID.COMMON_NAME, common_name),
            crypto_x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test Org"),
            crypto_x509.NameAttribute(NameOID.COUNTRY_NAME, "SE"),
        ]
    )
    certificate = (
        crypto_x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(private_key.public_key())
        .serial_number(1)
        .not_valid_before(
            datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1)
        )
        .not_valid_after(
            datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=30)
        )
        .add_extension(
            crypto_x509.SubjectAlternativeName(
                [crypto_x509.DNSName(common_name)]
            ),
            critical=False,
        )
        .add_extension(
            crypto_x509.BasicConstraints(ca=True, path_length=None),
            critical=True,
        )
        .sign(private_key, hashes.SHA256())
    )
    return certificate.public_bytes(serialization.Encoding.DER)


class MinimalApduChannel:
    def __init__(
        self,
        configured_data_response: bytes,
        eim_configuration_response: bytes,
        eid_response: bytes,
    ):
        self.configured_data_response = configured_data_response
        self.eim_configuration_response = eim_configuration_response
        self.eid_response = eid_response
        self.send_calls = []

    def reset(self) -> bool:
        return False

    def exchange(self, apdu: bytes, log_name: str) -> tuple[bytes, int, int]:
        self.send_calls.append((log_name, apdu))
        return b"", 0x90, 0x00

    def send(self, apdu: bytes, log_name: str) -> bytes:
        self.send_calls.append((log_name, apdu))
        if "GetEuiccChallenge" in log_name:
            return bytes.fromhex("AA55AA55AA55AA55AA55AA55AA55AA55")
        if "GetEuiccConfiguredData" in log_name:
            return self.configured_data_response
        if "GetEimConfigurationData" in log_name:
            return self.eim_configuration_response
        if "InspectEimConfigurationData" in log_name:
            return self.eim_configuration_response
        if "GetEuiccInfo1" in log_name:
            return bytes.fromhex("BF2000")
        if "GetEuiccInfo2" in log_name:
            return bytes.fromhex("BF2200")
        if "GetEID" in log_name:
            return self.eid_response
        return b""


class HandshakeStkBootstrapApduChannel:
    """Stub apdu_channel that fails ES10b GetEuiccInfo1 with 6985 once and
    refuses the MANAGE CHANNEL recovery path so the orchestrator must
    fall through to the STK mode bootstrap. Mirrors the failure mode
    seen on terminals that reject supplementary channels entirely.
    """

    def __init__(self):
        self.send_calls = []
        self._fail_info1_once = True

    def reset(self) -> bool:
        return False

    def exchange(self, apdu: bytes, log_name: str) -> tuple[bytes, int, int]:
        self.send_calls.append((log_name, apdu))
        return b"", 0x90, 0x00

    def send(self, apdu: bytes, log_name: str) -> bytes:
        self.send_calls.append((log_name, apdu))
        if "[OPEN LOGICAL CHANNEL]" in log_name:
            raise IOError("APDU Failed: 6881")
        if log_name == "HANDSHAKE: GetEuiccInfo1" and self._fail_info1_once:
            self._fail_info1_once = False
            raise IOError("APDU Failed: 6985")
        if "[STK MODE TERMINAL CAPABILITY]" in log_name:
            return b""
        if "[STK MODE SELECT ISD-R]" in log_name:
            return b""
        if "[STK MODE TERMINAL PROFILE]" in log_name:
            return b""
        if "[STK MODE BASIC]" in log_name and "GetEuiccInfo1" in log_name:
            return bytes.fromhex("BF2000")
        if "[STK MODE BASIC]" in log_name and "GetEuiccChallenge" in log_name:
            return bytes.fromhex("AA55AA55AA55AA55AA55AA55AA55AA55")
        if "GetEuiccInfo1" in log_name:
            return bytes.fromhex("BF2000")
        if "GetEuiccChallenge" in log_name:
            return bytes.fromhex("AA55AA55AA55AA55AA55AA55AA55AA55")
        return b""


class ResetTrackingApduChannel(MinimalApduChannel):
    def __init__(self):
        super().__init__(
            configured_data_response=b"",
            eim_configuration_response=b"",
            eid_response=b"",
        )
        self.reset_calls = 0

    def reset(self) -> bool:
        self.reset_calls += 1
        return True


class TimeoutProvider:
    def __init__(self):
        self.poll_eim_calls = []

    def get_eim_package(self, request_obj):
        self.poll_eim_calls.append(request_obj)
        raise TimeoutError("The read operation timed out")


class _DummyEimBinaryResponseHandle:
    def __init__(self, payload: bytes):
        self._payload = payload

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def read(self) -> bytes:
        return self._payload


class RecordingPinnedBypassEimClient(Es9LikeClient):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.open_contexts = []
        self.open_pinned_spki_args = []
        self._verified_context = object()
        self._response_payload = b"{}"

    def _build_ssl_context_for_endpoint(
        self,
        endpoint: str,
        trust_hint_ci_pkid: str = "",
        use_configured_ca_bundle: bool = True,
        log_label: str = "ES9",
    ):
        return self._verified_context

    def _open_http_response(
        self,
        request,
        ssl_context,
        endpoint: str,
        label: str,
        timeout_seconds: int | None = None,
        pinned_tls_spki: bytes | None = None,
    ):
        self.open_contexts.append(ssl_context)
        self.open_pinned_spki_args.append(pinned_tls_spki)
        return _DummyEimBinaryResponseHandle(self._response_payload)


class RecordingPinMismatchEimClient(RecordingPinnedBypassEimClient):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.open_errors = []

    def _open_http_response(
        self,
        request,
        ssl_context,
        endpoint: str,
        label: str,
        timeout_seconds: int | None = None,
        pinned_tls_spki: bytes | None = None,
    ):
        if len(self.open_errors) > 0:
            self.open_contexts.append(ssl_context)
            self.open_pinned_spki_args.append(pinned_tls_spki)
            raise self.open_errors.pop(0)
        return super()._open_http_response(
            request,
            ssl_context,
            endpoint,
            label,
            timeout_seconds=timeout_seconds,
            pinned_tls_spki=pinned_tls_spki,
        )


class DynamicRetryEimClient(Es9LikeClient):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.open_contexts = []
        self.use_configured_ca_bundle_flags = []
        self.dynamic_retry_calls = []
        self.bundle_paths = []
        self._initial_context = object()
        self._retry_context = object()
        self._response_payload = b"{}"

    def _build_ssl_context_for_endpoint(
        self,
        endpoint: str,
        trust_hint_ci_pkid: str = "",
        use_configured_ca_bundle: bool = True,
        log_label: str = "ES9",
    ):
        self.use_configured_ca_bundle_flags.append(use_configured_ca_bundle)
        return self._initial_context

    def _resolve_dynamic_ca_bundle_for_endpoint(
        self,
        endpoint: str,
        trust_hint_ci_pkid: str,
        initial_error: Exception,
    ) -> str:
        self.dynamic_retry_calls.append(
            (endpoint, trust_hint_ci_pkid, str(initial_error))
        )
        return "/tmp/live-eim-dynamic-ca.pem"

    def _create_default_context_with_bundle(self, bundle_path: str):
        self.bundle_paths.append(bundle_path)
        return self._retry_context

    def _open_http_response(
        self,
        request,
        ssl_context,
        endpoint: str,
        label: str,
        timeout_seconds: int | None = None,
        pinned_tls_spki: bytes | None = None,
    ):
        self.open_contexts.append(ssl_context)
        if ssl_context is self._initial_context:
            raise IOError("certificate verify failed")
        return _DummyEimBinaryResponseHandle(self._response_payload)


class LeafFallbackEimClient(Es9LikeClient):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.persisted_bundles = []
        self.handshake_bundle_paths = []
        self._leaf_bundle_path = "/tmp/live-eim-leaf.pem"

    def _fetch_server_certificate_chain_der(self, hostname: str, port: int) -> list[bytes]:
        return [build_self_signed_cert_der(hostname)]

    def _candidate_ca_bundle_paths(self, trust_hint_ci_pkid: str) -> list[str]:
        return []

    def _persist_presented_leaf_bundle(self, hostname: str, leaf_certificate):
        return self._leaf_bundle_path

    def _bundle_verifies_tls_handshake(
        self,
        endpoint: str,
        bundle_path: str,
        log_label: str = "ES9",
    ) -> bool:
        self.handshake_bundle_paths.append(bundle_path)
        return bundle_path == self._leaf_bundle_path

    def _remember_dynamic_ca_bundle(
        self,
        hostname: str,
        candidate_path: str,
        leaf_certificate,
        matched_subject: str,
        trust_hint_ci_pkid: str,
        chain_paths: list[str] | None = None,
        note: str = "",
    ) -> None:
        self.persisted_bundles.append(
            {
                "hostname": hostname,
                "candidate_path": candidate_path,
                "matched_subject": matched_subject,
                "trust_hint_ci_pkid": trust_hint_ci_pkid,
                "chain_paths": chain_paths,
                "note": note,
            }
        )


class NoPackageProvider:
    def __init__(self):
        self.poll_eim_calls = []
        self.provide_eim_package_result_calls = []

    def get_eim_package(self, request_obj):
        self.poll_eim_calls.append(request_obj)
        return SimpleNamespace(
            transaction_id="",
            euicc_package_list=[],
            package_format="",
            polling_complete=True,
            retry_after_seconds=0,
            eim_result_code=1,
        )

    def provide_eim_package_result(self, request_obj):
        self.provide_eim_package_result_calls.append(request_obj)
        return {}


class MixedFailureSweepProvider:
    def __init__(self):
        self.poll_eim_calls = []

    def get_eim_package(self, request_obj):
        self.poll_eim_calls.append(request_obj)
        call_index = len(self.poll_eim_calls)
        if call_index == 2:
            raise RuntimeError("certificate verify failed")
        return SimpleNamespace(
            transaction_id=f"tx-{call_index}",
            euicc_package_list=[],
            package_format="",
            polling_complete=True,
            retry_after_seconds=0,
            eim_result_code=1,
        )


class SequencedPollProvider:
    def __init__(self):
        self.poll_eim_calls = []
        self.provide_eim_package_result_calls = []

    def get_eim_package(self, request_obj):
        self.poll_eim_calls.append(request_obj)
        return SimpleNamespace(
            transaction_id="TX-1",
            euicc_package_list=["BF5103800101"],
            package_format="",
            polling_complete=False,
            retry_after_seconds=0,
            eim_result_code=None,
        )

    def provide_eim_package_result(self, request_obj):
        self.provide_eim_package_result_calls.append(request_obj)
        if len(self.provide_eim_package_result_calls) == 1:
            return {
                "transactionId": "TX-2",
                "euiccPackageList": ["BF5103800102"],
                "pollingComplete": False,
                "retryAfterSeconds": 0,
            }
        return {
            "transactionId": "TX-2",
            "euiccPackageList": [],
            "pollingComplete": True,
            "retryAfterSeconds": 0,
        }


class AcknowledgedPackageProvider:
    def __init__(self):
        self.poll_eim_calls = []
        self.provide_eim_package_result_calls = []

    def get_eim_package(self, request_obj):
        self.poll_eim_calls.append(request_obj)
        if len(self.poll_eim_calls) == 1:
            return SimpleNamespace(
                transaction_id="TX-ACK",
                euicc_package_list=["BF5103800101"],
                package_format="",
                polling_complete=False,
                retry_after_seconds=0,
                eim_result_code=None,
            )
        return SimpleNamespace(
            transaction_id="TX-ACK",
            euicc_package_list=[],
            package_format="",
            polling_complete=True,
            retry_after_seconds=0,
            eim_result_code=1,
        )

    def provide_eim_package_result(self, request_obj):
        self.provide_eim_package_result_calls.append(request_obj)
        return {
            "packageFormat": "eimAcknowledgements",
            "pollingComplete": True,
        }


class EmptyResponsePackageProvider:
    def __init__(self):
        self.poll_eim_calls = []
        self.provide_eim_package_result_calls = []

    def get_eim_package(self, request_obj):
        self.poll_eim_calls.append(request_obj)
        if len(self.poll_eim_calls) == 1:
            return SimpleNamespace(
                transaction_id="TX-EMPTY",
                euicc_package_list=["BF5203800101"],
                package_format="",
                polling_complete=False,
                retry_after_seconds=0,
                eim_result_code=None,
            )
        return SimpleNamespace(
            transaction_id="TX-EMPTY",
            euicc_package_list=[],
            package_format="",
            polling_complete=True,
            retry_after_seconds=0,
            eim_result_code=1,
        )

    def provide_eim_package_result(self, request_obj):
        self.provide_eim_package_result_calls.append(request_obj)
        return {
            "packageFormat": "emptyResponse",
            "pollingComplete": True,
        }


class DrainRoundSkipProvider:
    def __init__(self):
        self.poll_eim_calls = []
        self.provide_eim_package_result_calls = []
        self._per_fqdn_call_counts = {}

    def get_eim_package(self, request_obj):
        self.poll_eim_calls.append(request_obj)
        fqdn = str(getattr(request_obj, "eim_fqdn", "") or "").strip()
        call_count = self._per_fqdn_call_counts.get(fqdn, 0) + 1
        self._per_fqdn_call_counts[fqdn] = call_count
        if fqdn == "eim1.example.com":
            return SimpleNamespace(
                transaction_id="TX-DRAIN-1",
                euicc_package_list=[],
                package_format="",
                polling_complete=True,
                retry_after_seconds=0,
                eim_result_code=1,
            )
        if fqdn == "eim2.example.com" and call_count == 1:
            return SimpleNamespace(
                transaction_id="TX-DRAIN-2A",
                euicc_package_list=["BF5103800101"],
                package_format="",
                polling_complete=False,
                retry_after_seconds=0,
                eim_result_code=None,
            )
        return SimpleNamespace(
            transaction_id="TX-DRAIN-2B",
            euicc_package_list=[],
            package_format="",
            polling_complete=True,
            retry_after_seconds=0,
            eim_result_code=1,
        )

    def provide_eim_package_result(self, request_obj):
        self.provide_eim_package_result_calls.append(request_obj)
        return {
            "pollingComplete": True,
            "retryAfterSeconds": 0,
        }


class TerminalProvideResultProvider:
    def __init__(self):
        self.poll_eim_calls = []
        self.provide_eim_package_result_calls = []

    def get_eim_package(self, request_obj):
        self.poll_eim_calls.append(request_obj)
        return SimpleNamespace(
            transaction_id="TX-TERMINAL",
            euicc_package_list=["BF5103800101"],
            package_format="",
            polling_complete=False,
            retry_after_seconds=0,
            eim_result_code=None,
        )

    def provide_eim_package_result(self, request_obj):
        self.provide_eim_package_result_calls.append(request_obj)
        return SimpleNamespace(
            transaction_id="TX-TERMINAL",
            euicc_package_list=[],
            package_format="",
            polling_complete=True,
            retry_after_seconds=0,
            eim_result_code=127,
        )


class StagedPollApduChannel:
    def __init__(
        self,
        configured_data_response: bytes,
        eim_configuration_response: bytes,
        eid_response: bytes,
        fetch_data: bytes = bytes.fromhex("D009810301260082028182"),
    ):
        self.configured_data_response = configured_data_response
        self.eim_configuration_response = eim_configuration_response
        self.eid_response = eid_response
        self.fetch_data = fetch_data
        self.send_calls = []
        self.exchange_calls = []

    def reset(self) -> bool:
        return False

    def send(self, apdu: bytes, log_name: str) -> bytes:
        self.send_calls.append((log_name, apdu))
        if "GetEuiccChallenge" in log_name:
            return bytes.fromhex("AA55AA55AA55AA55AA55AA55AA55AA55")
        if "GetEuiccConfiguredData" in log_name:
            return self.configured_data_response
        if "GetEimConfigurationData" in log_name:
            return self.eim_configuration_response
        if "GetEuiccInfo1" in log_name:
            return bytes.fromhex("BF2000")
        if "GetEuiccInfo2" in log_name:
            return bytes.fromhex("BF2208810300F110840100")
        if "GetEID" in log_name:
            return self.eid_response
        return b""

    def exchange(self, apdu: bytes, log_name: str):
        self.exchange_calls.append((log_name, apdu))
        if "STATUS" in log_name:
            return b"", 0x91, 0x09
        if "FETCH" in log_name:
            return self.fetch_data, 0x90, 0x00
        return b"", 0x90, 0x00


class InstallCaptureApduChannel:
    def __init__(self):
        self.send_calls = []

    def reset(self) -> bool:
        return False

    def send(self, apdu: bytes, log_name: str) -> bytes:
        self.send_calls.append((log_name, apdu))
        if "LoadBoundProfilePackage" in log_name:
            return b""
        return b""


class LogicalChannelCaptureApduChannel:
    def __init__(self):
        self.send_calls = []
        self.send_chunked_calls = []

    def reset(self) -> bool:
        return False

    def exchange(self, apdu: bytes, log_name: str) -> tuple[bytes, int, int]:
        self.send_calls.append((log_name, apdu))
        return b"", 0x90, 0x00

    def send(self, apdu: bytes, log_name: str) -> bytes:
        self.send_calls.append((log_name, apdu))
        if log_name == "INIT: OPEN LOGICAL CHANNEL":
            return b"\x01"
        if "GetEuiccInfo1" in log_name:
            return bytes.fromhex("BF2000")
        if "GetEuiccChallenge" in log_name:
            return bytes.fromhex("AA55AA55AA55AA55AA55AA55AA55AA55")
        return b""

    def send_chunked(self, cla, ins, p1, p2_start, payload, log_name, chunk_size=0xFF):
        self.send_chunked_calls.append((cla, ins, p1, p2_start, payload, log_name, chunk_size))
        if "PrepareDownload" in log_name:
            return bytes.fromhex("BF2100")
        if "AuthenticateServer" in log_name:
            return bytes.fromhex("BF3800")
        return b""


class LogicalChannelSelectFailureApduChannel(LogicalChannelCaptureApduChannel):
    def send(self, apdu: bytes, log_name: str) -> bytes:
        self.send_calls.append((log_name, apdu))
        if log_name == "INIT: OPEN LOGICAL CHANNEL":
            return b"\x01"
        if log_name == "INIT: SELECT ISD-R CH1":
            raise IOError("APDU Failed: 6999")
        return b""


class LiveSplitTests(unittest.TestCase):
    def test_live_config_paths_resolve_inside_live_tree(self):
        cfg = LiveConfig()
        self.assertIn(os.path.join("Workspace", "SCP11", "live"), cfg.CERT_PATH_AUTH)
        self.assertIn(os.path.join("Workspace", "SCP11", "live"), cfg.KEY_PATH_PB)

    def test_test_config_alias_uses_live_tree(self):
        cfg = RelayTestConfig()
        self.assertIn(os.path.join("Workspace", "SCP11", "live"), cfg.CERT_PATH_AUTH)
        self.assertIn(os.path.join("Workspace", "SCP11", "live"), cfg.KEY_PATH_PB)

    def test_main_wrapper_launches_live_shell(self):
        with mock.patch.object(main_wrapper.importlib, "reload", side_effect=lambda module: module):
            with mock.patch("SCP11.live.main.SGP22Client.run_shell") as mocked:
                main_wrapper.run_scp11_live()
        mocked.assert_called_once_with()

    def test_live_client_applies_global_debug_to_transport(self):
        fake_channel = SimpleNamespace(set_raw_apdu_logging=mock.Mock())
        client = scp11_live_main.SGP22Client.__new__(scp11_live_main.SGP22Client)
        client.cfg = SimpleNamespace()
        client.apdu_channel = None
        client.profile_provider = None
        client.orchestrator = None
        client._build_apdu_channel = mock.Mock(return_value=fake_channel)
        client._build_profile_provider = mock.Mock(return_value=object())
        client._orchestrator_cls = lambda **kwargs: SimpleNamespace()

        with mock.patch.dict(os.environ, {"YGGDRASIM_GLOBAL_DEBUG": "1"}, clear=False):
            scp11_live_main.SGP22Client._build_runtime(client)

        fake_channel.set_raw_apdu_logging.assert_called_once_with(True)

    def test_main_wrapper_launches_local_entry(self):
        with mock.patch.object(main_wrapper.importlib, "reload", side_effect=lambda module: module):
            with mock.patch("SCP11.local_access.main.entry") as mocked:
                main_wrapper.run_scp11_local()
        mocked.assert_called_once_with()

    def test_main_wrapper_launches_local_eim_entry(self):
        with mock.patch.object(main_wrapper.importlib, "reload", side_effect=lambda module: module):
            with mock.patch("SCP11.eim_local.main.entry") as mocked:
                main_wrapper.run_scp11_eim_local()
        mocked.assert_called_once_with()

    def test_main_menu_alpha_choices_route_esim_and_local_shells(self):
        with mock.patch.object(main_wrapper, "run_scp11_live") as mocked_live:
            main_wrapper._dispatch_main_menu_choice("3A")
        mocked_live.assert_called_once_with()

        with mock.patch.object(main_wrapper, "run_scp11_local") as mocked_local:
            main_wrapper._dispatch_main_menu_choice("3C")
        mocked_local.assert_called_once_with()

        with mock.patch.object(main_wrapper, "run_scp11_eim_local") as mocked_eim_local:
            main_wrapper._dispatch_main_menu_choice("3D")
        mocked_eim_local.assert_called_once_with()

    def test_removed_main_menu_choices_do_not_dispatch(self):
        for removed_choice in ("3B", "3P", "4"):
            with self.subTest(choice=removed_choice):
                with mock.patch.object(main_wrapper, "run_scp11_live") as mocked_live:
                    with mock.patch.object(main_wrapper, "run_scp11_local") as mocked_local:
                        with mock.patch.object(main_wrapper, "run_scp11_eim_local") as mocked_eim_local:
                            main_wrapper._dispatch_main_menu_choice(removed_choice)
                mocked_live.assert_not_called()
                mocked_local.assert_not_called()
                mocked_eim_local.assert_not_called()

    def test_main_menu_alpha_choices_route_automation_entries(self):
        with mock.patch.object(main_wrapper, "run_scp03_script") as mocked_script:
            main_wrapper._dispatch_main_menu_choice("9A")
        mocked_script.assert_called_once_with()

        with mock.patch.object(main_wrapper, "run_scp03_report") as mocked_report:
            main_wrapper._dispatch_main_menu_choice("9B")
        mocked_report.assert_called_once_with()

        with mock.patch.object(main_wrapper, "run_scp80_script") as mocked_ota_script:
            main_wrapper._dispatch_main_menu_choice("9C")
        mocked_ota_script.assert_called_once_with()

        with mock.patch.object(main_wrapper, "run_ota_local") as mocked_ota_local:
            main_wrapper._dispatch_main_menu_choice("2b")
        mocked_ota_local.assert_called_once_with()

    def test_main_menu_legacy_numeric_choices_remain_compatible(self):
        with mock.patch.object(main_wrapper, "run_scp11_live") as mocked_live:
            main_wrapper._dispatch_main_menu_choice("3")
        mocked_live.assert_called_once_with()

        with mock.patch.object(main_wrapper, "run_scp03_report") as mocked_report:
            main_wrapper._dispatch_main_menu_choice("10")
        mocked_report.assert_called_once_with()

    def test_live_build_eim_poll_request_uses_minimal_bf4f(self):
        configured_data = wrap_tlv("BF3C", wrap_tlv("80", b"rsp.example.com"))
        eim_configuration = wrap_tlv(
            "BF55",
            wrap_tlv(
                "A0",
                wrap_tlv(
                    "30",
                    b"".join(
                        [
                            wrap_tlv("80", b"manager-1"),
                            wrap_tlv("81", b"eim1.example.test"),
                            wrap_tlv("82", b"\x01"),
                        ]
                    ),
                ),
            ),
        )
        apdu_channel = MinimalApduChannel(
            configured_data_response=configured_data,
            eim_configuration_response=eim_configuration,
            eid_response=wrap_tlv("5A", bytes.fromhex("89049032000000000000000000000101")),
        )
        cfg = SimpleNamespace(
            AID_ISD_R=bytes.fromhex("A0000005591010FFFFFFFF8900000100"),
        )
        orchestrator = SGP22Orchestrator(
            cfg=cfg,
            apdu_channel=apdu_channel,
            profile_provider=None,
        )

        orchestrator.state.card_challenge = bytes.fromhex("AA55AA55AA55AA55AA55AA55AA55AA55")
        request = orchestrator._build_eim_poll_request(matching_id="MATCH-1", entry_index=0)

        self.assertEqual(
            request.raw_body,
            bytes.fromhex("BF4F125A1089049032000000000000000000000101"),
        )
        self.assertEqual(request.euicc_challenge, "")
        self.assertFalse(any(call[0] == "EIM: GetEuiccChallenge" for call in apdu_channel.send_calls))

    def test_live_package_data_uses_requesting_eim_association_token(self):
        eim_configuration = wrap_tlv(
            "BF55",
            b"".join(
                [
                    wrap_tlv(
                        "A0",
                        wrap_tlv(
                            "30",
                            b"".join(
                                [
                                    wrap_tlv("80", b"manager-1"),
                                    wrap_tlv("81", b"eim1.example.test"),
                                    wrap_tlv("82", b"\x01"),
                                    wrap_tlv("84", b"\x01"),
                                ]
                            ),
                        ),
                    ),
                    wrap_tlv(
                        "A0",
                        wrap_tlv(
                            "30",
                            b"".join(
                                [
                                    wrap_tlv("80", b"manager-2"),
                                    wrap_tlv("81", b"eim2.example.test"),
                                    wrap_tlv("82", b"\x01"),
                                    wrap_tlv("84", b"\x02"),
                                ]
                            ),
                        ),
                    ),
                ]
            ),
        )
        apdu_channel = MinimalApduChannel(
            configured_data_response=b"",
            eim_configuration_response=eim_configuration,
            eid_response=wrap_tlv("5A", bytes.fromhex("89049032123456789012345678901234")),
        )
        orchestrator = SGP22Orchestrator(
            cfg=SimpleNamespace(),
            apdu_channel=apdu_channel,
            profile_provider=None,
        )
        orchestrator._sync_pending_notifications = lambda *args, **kwargs: None
        inner_request = wrap_tlv("BF52", wrap_tlv("5C", bytes.fromhex("84")))
        signed_request = wrap_tlv(
            "30",
            b"".join(
                [
                    wrap_tlv("80", b"manager-2"),
                    wrap_tlv("5A", bytes.fromhex("89049032123456789012345678901234")),
                    wrap_tlv("81", b"\x35"),
                    wrap_tlv("82", b"\x00\x00\x00\x00\x00\x00\x04\xA3"),
                    wrap_tlv("A0", inner_request),
                ]
            ),
        )
        package = wrap_tlv("BF52", signed_request + wrap_tlv("5F37", b"\xCC" * 64))

        response = orchestrator._relay_eim_package_to_card(package, poll_round=1, package_index=1)

        self.assertTrue(response.startswith(bytes.fromhex("BF52")))
        self.assertIn(bytes.fromhex("840102"), response)
        self.assertNotIn(bytes.fromhex("840101"), response)

    def test_live_profile_download_trigger_keeps_localized_bridge_base_url(self):
        provider = SimpleNamespace(set_base_url=mock.Mock())
        orchestrator = SGP22Orchestrator(
            cfg=SimpleNamespace(),
            apdu_channel=SimpleNamespace(),
            profile_provider=provider,
        )
        # A local extension seeds this override on the orchestrator in
        # extension-driven flows. Core ES9+ code reads it as an opaque
        # string without knowing about the bridge.
        orchestrator._profile_download_base_url_override = "https://127.0.0.1:19443"
        captured: dict[str, str] = {}

        def fake_run_flow(matching_id: str = "", smdp_address: str = "") -> None:
            captured["matching_id"] = matching_id
            captured["smdp_address"] = smdp_address
            orchestrator.state.load_bpp_response = bytes.fromhex("BF3700")

        orchestrator.run_flow = fake_run_flow
        package = wrap_tlv(
            "BF54",
            wrap_tlv("82", b"\x01\x02\x03\x04")
            + wrap_tlv("30", wrap_tlv("80", b"LPA:1$yggdrasim.smdpp.example.test$MATCH-54")),
        )

        response = orchestrator._relay_eim_package_to_card(package, poll_round=1, package_index=1)

        provider.set_base_url.assert_called_once_with("https://127.0.0.1:19443")
        self.assertEqual(captured["matching_id"], "MATCH-54")
        self.assertEqual(captured["smdp_address"], "yggdrasim.smdpp.example.test")
        self.assertEqual(response, bytes.fromhex("BF5409820401020304BF3700"))

    def test_live_phase_connect_matches_test_certificate_bootstrap(self):
        apdu_channel = MinimalApduChannel(
            configured_data_response=b"",
            eim_configuration_response=b"",
            eid_response=b"",
        )
        cfg = SimpleNamespace(
            AID_ISD_R=bytes.fromhex("A0000005591010FFFFFFFF8900000100"),
        )
        orchestrator = SGP22Orchestrator(
            cfg=cfg,
            apdu_channel=apdu_channel,
            profile_provider=None,
        )

        orchestrator._phase_connect()

        call_names = [name for name, _ in apdu_channel.send_calls]
        self.assertIn("INIT: TERMINAL CAPABILITY", call_names)
        self.assertEqual(
            apdu_channel.send_calls[0][1],
            bytes.fromhex("80AA00000AA9088100830107840101"),
        )

    def test_live_phase_connect_bootstraps_logical_channel_when_enabled(self):
        apdu_channel = LogicalChannelCaptureApduChannel()
        orchestrator = SGP22Orchestrator(
            cfg=SimpleNamespace(
                AID_ISD_R=bytes.fromhex("A0000005591010FFFFFFFF8900000100"),
                ES10B_USE_LOGICAL_CHANNEL=True,
            ),
            apdu_channel=apdu_channel,
            profile_provider=None,
        )

        orchestrator._phase_connect()

        self.assertEqual(orchestrator._es10b_logical_channel, 1)
        all_names = [name for name, _ in apdu_channel.send_calls]
        self.assertIn("INIT: TERMINAL CAPABILITY", all_names)
        self.assertIn("INIT: OPEN LOGICAL CHANNEL", all_names)
        self.assertIn("INIT: SELECT ISD-R CH1", all_names)
        self.assertEqual(apdu_channel.send_calls[0][1], bytes.fromhex("80AA00000AA9088100830107840101"))
        open_channel_call = next(call for call in apdu_channel.send_calls if call[0] == "INIT: OPEN LOGICAL CHANNEL")
        self.assertEqual(open_channel_call[1], bytes.fromhex("0070000000"))
        select_isd_r_ch1_call = next(call for call in apdu_channel.send_calls if call[0] == "INIT: SELECT ISD-R CH1")
        self.assertEqual(select_isd_r_ch1_call[1], bytes.fromhex("01A4040010A0000005591010FFFFFFFF8900000100"))
        status_ch0_call = next(call for call in apdu_channel.send_calls if call[0] == "INIT: STATUS CH0")
        self.assertEqual(status_ch0_call[1], bytes.fromhex("80F2000C00"))
        self.assertNotIn("INIT: TERMINAL PROFILE CH1", all_names)

    @staticmethod
    def _connect_on_logical_channel(note_renderer):
        orchestrator = SGP22Orchestrator(
            cfg=SimpleNamespace(
                AID_ISD_R=bytes.fromhex("A0000005591010FFFFFFFF8900000100"),
                ES10B_USE_LOGICAL_CHANNEL=True,
            ),
            apdu_channel=LogicalChannelCaptureApduChannel(),
            profile_provider=None,
        )
        previous = set_apdu_trace_note_renderer(note_renderer)
        output = io.StringIO()
        try:
            with mock.patch.dict(os.environ, {GLOBAL_DEBUG_ENV: "1"}), redirect_stdout(output):
                orchestrator._phase_connect()
        finally:
            set_apdu_trace_note_renderer(previous)
        return output.getvalue()

    def test_live_phase_connect_narrates_through_the_installed_note_renderer(self):
        notes = []

        printed = self._connect_on_logical_channel(notes.append)

        self.assertEqual(notes, ["Phase: Connect", "ES10b logical channel active: CH1."])
        self.assertEqual(printed, "")

    def test_live_phase_connect_prints_its_built_in_lines_without_a_note_renderer(self):
        printed = self._connect_on_logical_channel(None)

        self.assertEqual(
            printed,
            "\n[*] Phase: Connect\n[*] ES10b logical channel active: CH1.\n",
        )

    def test_live_phase_connect_closes_open_channel_after_failed_bootstrap(self):
        apdu_channel = LogicalChannelSelectFailureApduChannel()
        orchestrator = SGP22Orchestrator(
            cfg=SimpleNamespace(
                AID_ISD_R=bytes.fromhex("A0000005591010FFFFFFFF8900000100"),
                ES10B_USE_LOGICAL_CHANNEL=True,
            ),
            apdu_channel=apdu_channel,
            profile_provider=None,
        )

        orchestrator._phase_connect()

        self.assertEqual(orchestrator._es10b_logical_channel, 0)
        call_names = [name for name, _ in apdu_channel.send_calls]
        self.assertIn("INIT: SELECT ISD-R CH1", call_names)
        self.assertIn("INIT: CLOSE LOGICAL CHANNEL 1 AFTER FAILED BOOTSTRAP", call_names)
        self.assertIn("INIT: SELECT ISD-R", call_names)
        close_call = next(
            call for call in apdu_channel.send_calls
            if call[0] == "INIT: CLOSE LOGICAL CHANNEL 1 AFTER FAILED BOOTSTRAP"
        )
        self.assertEqual(close_call[1], bytes.fromhex("0070800100"))

    def test_live_phase_connect_does_not_reset_card_by_default(self):
        apdu_channel = ResetTrackingApduChannel()
        orchestrator = SGP22Orchestrator(
            cfg=SimpleNamespace(
                AID_ISD_R=bytes.fromhex("A0000005591010FFFFFFFF8900000100"),
            ),
            apdu_channel=apdu_channel,
            profile_provider=None,
        )

        orchestrator._phase_connect()

        self.assertEqual(apdu_channel.reset_calls, 0)

    def test_live_phase_connect_ignores_legacy_reset_flag(self):
        apdu_channel = ResetTrackingApduChannel()
        orchestrator = SGP22Orchestrator(
            cfg=SimpleNamespace(
                AID_ISD_R=bytes.fromhex("A0000005591010FFFFFFFF8900000100"),
                RESET_CARD_BEFORE_FLOW=True,
            ),
            apdu_channel=apdu_channel,
            profile_provider=None,
        )

        orchestrator._phase_connect()

        self.assertEqual(apdu_channel.reset_calls, 0)

    def test_live_authentication_seed_retries_with_stk_mode_after_6985(self):
        apdu_channel = HandshakeStkBootstrapApduChannel()
        orchestrator = SGP22Orchestrator(
            cfg=SimpleNamespace(
                AID_ISD_R=bytes.fromhex("A0000005591010FFFFFFFF8900000100"),
            ),
            apdu_channel=apdu_channel,
            profile_provider=None,
        )
        mocked_auth = mock.Mock(return_value={"provider": "live"})
        orchestrator._initiate_authentication_with_provider = mocked_auth

        orchestrator._phase_connect()
        auth_seed = orchestrator._phase_authentication_seed(
            matching_id="MATCH-LIVE-6985",
            smdp_address="rsp.example.com",
        )

        mocked_auth.assert_called_once_with(bytes.fromhex("BF2000"), smdp_address="rsp.example.com")
        self.assertEqual(auth_seed["provider"], "live")
        self.assertEqual(auth_seed["matching_id"], "MATCH-LIVE-6985")
        call_names = [name for name, _ in apdu_channel.send_calls]
        self.assertIn("INIT: TERMINAL CAPABILITY", call_names)
        self.assertIn("HANDSHAKE: GetEuiccInfo1", call_names)
        self.assertIn("HANDSHAKE: GetEuiccInfo1 [STK MODE BASIC]", call_names)
        self.assertIn("HANDSHAKE: GetEuiccChallenge [STK MODE BASIC]", call_names)

    def test_live_get_eim_package_timeout_probes_variant_before_raising(self):
        orchestrator = SGP22Orchestrator(
            cfg=SimpleNamespace(),
            apdu_channel=None,
            profile_provider=TimeoutProvider(),
        )
        request = EimPollRequest(
            eim_fqdn="eim1.example.test",
            eim_id="manager-1",
            eim_id_type="1",
            counter_value="0",
            association_token="",
            supported_protocol="3",
            euicc_ci_pkid="",
            indirect_profile_download="0",
            euicc_configured_data="",
            eim_configuration_data="",
            eid="89049032000000000000000000000101",
            raw_body=bytes.fromhex("BF4F125A1089049032000000000000000000000101"),
        )

        with self.assertRaises(RuntimeError) as raised:
            orchestrator._get_eim_package(request)

        self.assertIn("timed out", str(raised.exception))
        self.assertEqual(len(orchestrator.profile_provider.poll_eim_calls), 2)
        self.assertNotEqual(
            orchestrator.profile_provider.poll_eim_calls[0].raw_body,
            orchestrator.profile_provider.poll_eim_calls[1].raw_body,
        )

    def test_live_es9_client_uses_json_eim_request_when_binary_body_absent(self):
        class JsonFallbackClient(Es9LikeClient):
            def __init__(self):
                super().__init__(base_url="https://rsp.example.com")
                self.json_calls = []

            def _post_json_to_base_url(self, base_url, path, body, **kwargs):
                self.json_calls.append((base_url, path, body, kwargs))
                return {"pollingComplete": True}

        client = JsonFallbackClient()
        request = EimPollRequest(
            eim_fqdn="eim1.example.test",
            eim_id="manager-1",
            eim_id_type="1",
            counter_value="0",
            association_token="",
            supported_protocol="3",
            euicc_ci_pkid="",
            indirect_profile_download="0",
            euicc_configured_data="",
            eim_configuration_data="",
        )

        response = client._dispatch_eim_request(request)

        self.assertEqual(response, {"pollingComplete": True})
        self.assertEqual(len(client.json_calls), 1)
        base_url, path, body, kwargs = client.json_calls[0]
        self.assertEqual(base_url, "https://eim1.example.test")
        self.assertEqual(path, "/gsma/rsp2/asn1")
        self.assertEqual(body["eimFqdn"], "eim1.example.test")
        self.assertTrue(kwargs["use_configured_ca_bundle"])

    def test_live_binary_bf50_result_error_sets_result_code(self):
        client = Es9LikeClient(base_url="https://rsp.example.com")

        decoded = client._parse_eim_binary_response(bytes.fromhex("BF500302017F"))

        self.assertEqual(decoded["packageFormat"], "provideEimPackageResultError")
        self.assertEqual(decoded["eimResultCode"], 127)
        self.assertTrue(decoded["pollingComplete"])

    def test_live_provide_eim_package_result_rejects_raw_es10b_response(self):
        orchestrator = SGP22Orchestrator(
            cfg=SimpleNamespace(),
            apdu_channel=None,
            profile_provider=None,
        )

        payload = orchestrator._build_provide_eim_package_result_tlv(
            bytes.fromhex("BF2D00"),
            eid="89049032000000000000000000000101",
        )

        self.assertEqual(
            payload,
            bytes.fromhex("BF50175A1089049032000000000000000000000101A003020101"),
        )

    def test_live_profile_state_package_relays_signed_bf51_to_card(self):
        signed_package = wrap_tlv(
            "BF51",
            wrap_tlv("30", wrap_tlv("A0", wrap_tlv("BF2D", b"")))
            + wrap_tlv("5F37", b"\x11" * 64),
        )
        signed_result = wrap_tlv("BF51", wrap_tlv("A0", wrap_tlv("80", b"\x01")))
        apdu_channel = MinimalApduChannel(
            configured_data_response=b"",
            eim_configuration_response=b"",
            eid_response=b"",
        )
        original_send = apdu_channel.send

        def send_with_signed_result(apdu: bytes, log_name: str) -> bytes:
            apdu_channel.send_calls.append((log_name, apdu))
            if log_name.startswith("EIM: RelayPackage"):
                return signed_result
            return original_send(apdu, log_name)

        apdu_channel.send = send_with_signed_result
        orchestrator = SGP22Orchestrator(
            cfg=SimpleNamespace(),
            apdu_channel=apdu_channel,
            profile_provider=None,
        )

        response = orchestrator._relay_eim_package_to_card(
            signed_package,
            poll_round=1,
            package_index=1,
        )

        self.assertEqual(response, signed_result)
        relay_calls = [
            call for call in apdu_channel.send_calls
            if call[0].startswith("EIM: RelayPackage")
        ]
        self.assertEqual(len(relay_calls), 1)
        self.assertEqual(relay_calls[0][1][0], 0x80)
        self.assertEqual(relay_calls[0][1][1], 0xE2)
        self.assertEqual(relay_calls[0][1][2], 0x91)
        self.assertEqual(relay_calls[0][1][5:5 + relay_calls[0][1][4]], signed_package)

    def test_live_profile_state_package_chunks_large_signed_bf51(self):
        signed_package = wrap_tlv(
            "BF51",
            wrap_tlv("30", wrap_tlv("A8", b"\x22" * 300))
            + wrap_tlv("5F37", b"\x11" * 64),
        )
        signed_result = wrap_tlv("BF51", wrap_tlv("A0", wrap_tlv("80", b"\x01")))
        apdu_channel = MinimalApduChannel(
            configured_data_response=b"",
            eim_configuration_response=b"",
            eid_response=b"",
        )
        original_send = apdu_channel.send

        def send_with_signed_result(apdu: bytes, log_name: str) -> bytes:
            apdu_channel.send_calls.append((log_name, apdu))
            if log_name.startswith("EIM: RelayPackage"):
                return signed_result
            return original_send(apdu, log_name)

        apdu_channel.send = send_with_signed_result
        orchestrator = SGP22Orchestrator(
            cfg=SimpleNamespace(),
            apdu_channel=apdu_channel,
            profile_provider=None,
        )

        response = orchestrator._relay_eim_package_to_card(
            signed_package,
            poll_round=1,
            package_index=1,
        )

        self.assertEqual(response, signed_result)
        relay_calls = [
            call for call in apdu_channel.send_calls
            if call[0].startswith("EIM: RelayPackage")
        ]
        self.assertGreater(len(relay_calls), 1)
        self.assertTrue(all(call[1][0] == 0x80 for call in relay_calls))
        self.assertTrue(all(call[1][1] == 0xE2 for call in relay_calls))
        self.assertEqual([call[1][2] for call in relay_calls[:-1]], [0x11] * (len(relay_calls) - 1))
        self.assertEqual(relay_calls[-1][1][2], 0x91)
        self.assertEqual([call[1][3] for call in relay_calls], list(range(len(relay_calls))))
        self.assertTrue(all(call[1][4] <= 0xFF for call in relay_calls))
        self.assertEqual(b"".join(call[1][5:5 + call[1][4]] for call in relay_calls), signed_package)

    def test_live_eim_poll_request_uses_init_banner_metadata_cache(self):
        class NoReadApduChannel:
            def send(self, apdu: bytes, log_name: str) -> bytes:
                raise AssertionError(f"unexpected APDU read: {log_name}")

        eim_configuration = wrap_tlv(
            "BF55",
            wrap_tlv(
                "A0",
                wrap_tlv(
                    "30",
                    b"".join(
                        [
                            wrap_tlv("80", b"manager-1"),
                            wrap_tlv("81", b"eim1.example.com"),
                            wrap_tlv("82", b"\x01"),
                        ]
                    ),
                ),
            ),
        )
        configured_data = wrap_tlv("BF3C", wrap_tlv("80", b"rsp.example.com"))
        orchestrator = SGP22Orchestrator(
            cfg=SimpleNamespace(),
            apdu_channel=NoReadApduChannel(),
            profile_provider=None,
        )
        orchestrator.cache_eim_poll_metadata(
            eid="89049032000000000000000000000101",
            euicc_configured_data=configured_data,
            eim_configuration_data=eim_configuration,
            euicc_info1=wrap_tlv("BF20", b"\x82\x03\x02\x05\x00"),
            euicc_info2=wrap_tlv("BF22", b"\x81\x03\x02\x03\x01"),
        )

        request = orchestrator._build_eim_poll_request(matching_id="MATCH-1", entry_index=0)

        self.assertEqual(request.eid, "89049032000000000000000000000101")
        self.assertEqual(request.eim_fqdn, "eim1.example.com")
        self.assertEqual(request.eim_id, "manager-1")
        self.assertTrue(len(request.euicc_configured_data) > 0)
        self.assertTrue(len(request.eim_configuration_data) > 0)

    def test_live_eim_poll_request_uses_fqdn_eim_id_when_fqdn_field_absent(self):
        eim_configuration = wrap_tlv(
            "BF55",
            wrap_tlv(
                "A0",
                wrap_tlv(
                    "30",
                    b"".join(
                        [
                            wrap_tlv("80", b"eim1.example.test"),
                            wrap_tlv("82", b"\x02"),
                        ]
                    ),
                ),
            ),
        )
        configured_data = wrap_tlv("BF3C", wrap_tlv("80", b"rsp.example.test"))
        orchestrator = SGP22Orchestrator(
            cfg=SimpleNamespace(),
            apdu_channel=MinimalApduChannel(
                configured_data_response=b"",
                eim_configuration_response=b"",
                eid_response=b"",
            ),
            profile_provider=None,
        )
        orchestrator.cache_eim_poll_metadata(
            eid="89049032000000000000000000000101",
            euicc_configured_data=configured_data,
            eim_configuration_data=eim_configuration,
            euicc_info1=wrap_tlv("BF20", b"\x82\x03\x02\x05\x00"),
            euicc_info2=wrap_tlv("BF22", b"\x81\x03\x02\x03\x01"),
        )

        request = orchestrator._build_eim_poll_request(matching_id="MATCH-1", entry_index=0)

        self.assertEqual(request.eim_fqdn, "eim1.example.test")
        self.assertEqual(request.eim_id, "eim1.example.test")
        self.assertEqual(request.eim_id_type, "eimIdTypeFqdn (2)")

    def test_live_eim_poll_summary_reports_processed_packages_for_attempt(self):
        orchestrator = SGP22Orchestrator(
            cfg=SimpleNamespace(),
            apdu_channel=SimpleNamespace(),
            profile_provider=None,
        )
        request = EimPollRequest(
            eim_fqdn="eim1.example.test",
            eim_id="eim1.example.test",
            eim_id_type="eimIdTypeFqdn (2)",
            counter_value="1",
            association_token="0",
            supported_protocol="1",
            euicc_ci_pkid="",
            indirect_profile_download="0",
            euicc_configured_data="",
            eim_configuration_data="",
        )
        orchestrator._last_eim_poll_response = SimpleNamespace(
            euicc_package_list=[],
            polling_complete=True,
            eim_result_code=1,
        )
        stdout = io.StringIO()

        with redirect_stdout(stdout):
            orchestrator._print_eim_poll_entry_summary(
                ordinal=1,
                total_entries=2,
                entry_index=7,
                request=request,
                drain_round=2,
                outcome={
                    "packages_relayed": 1,
                    "final_result_code": 1,
                    "polling_complete": True,
                },
            )

        rendered = stdout.getvalue()
        self.assertIn(
            "attempt=drain-2 entry=1/2 config_index=7 eim=eim1.example.test",
            rendered,
        )
        self.assertIn("processed=1 package(s)", rendered)
        self.assertIn("final=noEimPackageAvailable(1)", rendered)
        self.assertNotIn("packages=0", rendered)

    def test_live_eim_binary_logs_full_provide_result_body(self):
        client = RecordingPinnedBypassEimClient(base_url="https://rsp.example.com")
        body = bytes.fromhex("BF5041") + bytes(range(65))
        stdout = io.StringIO()

        with mock.patch.dict(os.environ, {"YGGDRASIM_GLOBAL_DEBUG": "1"}):
            with redirect_stdout(stdout):
                response = client._post_eim_binary("https://eim1.example.test", body, b"")

        self.assertEqual(response, {})
        self.assertIn(
            f"[*] eIM request full ProvideEimPackageResult hex={body.hex().upper()}",
            stdout.getvalue(),
        )

    def test_live_eim_binary_can_bypass_bf55_direct_tls_pin(self):
        client = RecordingPinnedBypassEimClient(base_url="https://rsp.example.com")
        client.set_eim_tls_public_key_pinning_enabled(False)

        response = client._post_eim_binary(
            "https://127.0.0.1:18443",
            bytes.fromhex("BF4F125A1089049032000000000000000000000101"),
            b"\x01\x02",
        )

        self.assertEqual(response, {})
        self.assertEqual(client.open_pinned_spki_args, [None])
        self.assertEqual(len(client.open_contexts), 1)
        self.assertIs(client.open_contexts[0], client._verified_context)

    def test_live_eim_binary_pin_mismatch_falls_back_to_trust_path(self):
        # A rotated eIM TLS leaf invalidates the BF55 pin without making the
        # endpoint unreachable, so the poll continues over the CA-verified
        # path instead of failing the sweep.
        from SCP11.shared.tls_helpers import PinnedTlsMismatchError

        client = RecordingPinMismatchEimClient(base_url="https://rsp.example.com")
        client.open_errors = [
            PinnedTlsMismatchError(
                "Pinned TLS public key mismatch for eIM endpoint "
                "https://eim1.example.test/gsma/rsp2/asn1."
            ),
        ]

        response = client._post_eim_binary(
            "https://eim1.example.test",
            bytes.fromhex("BF4F125A1089049032000000000000000000000101"),
            b"\x01\x02",
        )

        self.assertEqual(response, {})
        self.assertEqual(client.open_pinned_spki_args, [b"\x01\x02", None])
        self.assertEqual(len(client.open_contexts), 2)
        self.assertIs(client.open_contexts[1], client._verified_context)

    def test_live_eim_binary_pin_mismatch_raises_when_pinning_required(self):
        from SCP11.shared.tls_helpers import PinnedTlsMismatchError

        client = RecordingPinMismatchEimClient(base_url="https://rsp.example.com")
        client.open_errors = [
            PinnedTlsMismatchError(
                "Pinned TLS public key mismatch for eIM endpoint "
                "https://eim1.example.test/gsma/rsp2/asn1."
            ),
        ]

        with mock.patch.dict(
            os.environ,
            {"YGGDRASIM_SCP11_REQUIRE_PINNED_TLS": "1"},
            clear=False,
        ):
            with self.assertRaises(PinnedTlsMismatchError):
                client._post_eim_binary(
                    "https://eim1.example.test",
                    bytes.fromhex("BF4F125A1089049032000000000000000000000101"),
                    b"\x01\x02",
                )

        self.assertEqual(len(client.open_contexts), 1)

    def test_missing_configured_ca_bundle_is_refused_not_silently_skipped(self):
        """A configured anchor that has gone missing must not be substituted.

        The path used to fall through to the per-host entry or the system
        store, so the operator kept believing traffic was pinned to their
        bundle. The provider chain check already refuses the same path.
        """
        client = Es9LikeClient(base_url="https://rsp.example.com")
        client._ca_bundle_path = "/nonexistent/yggdrasim-test-ca.pem"

        with self.assertRaises(RuntimeError) as caught:
            client._preferred_ca_bundle_for_endpoint(
                "https://eim1.esim.example.test/gsma/rsp2/asn1"
            )

        self.assertIn("/nonexistent/yggdrasim-test-ca.pem", str(caught.exception))
        self.assertIn("SET-ES9-CA", str(caught.exception))

    def test_missing_configured_ca_bundle_is_ignored_when_not_requested(self):
        # The eIM and ES9 sites both ask for the configured anchor now, but
        # the parameter still exists; a caller opting out must not trip the
        # refusal on a path it never intended to use.
        client = Es9LikeClient(base_url="https://rsp.example.com")
        client._ca_bundle_path = "/nonexistent/yggdrasim-test-ca.pem"
        client._dynamic_ca_lookup = {}

        self.assertEqual(
            client._preferred_ca_bundle_for_endpoint(
                "https://eim1.esim.example.test/gsma/rsp2/asn1",
                use_configured_ca_bundle=False,
            ),
            "",
        )

    def test_live_eim_binary_retries_with_dynamic_ca_bundle_when_tls_verify_fails(self):
        client = DynamicRetryEimClient(base_url="https://rsp.example.com")

        response = client._post_eim_binary(
            "https://eim1.example.test",
            bytes.fromhex("BF4F125A1089049032000000000000000000000101"),
            b"",
        )

        self.assertEqual(response, {})
        self.assertEqual(client.use_configured_ca_bundle_flags, [True])
        self.assertEqual(
            client.dynamic_retry_calls,
            [
                (
                    "https://eim1.example.test/gsma/rsp2/asn1",
                    "",
                    "certificate verify failed",
                )
            ],
        )
        self.assertEqual(client.bundle_paths, ["/tmp/live-eim-dynamic-ca.pem"])
        self.assertEqual(
            client.open_contexts,
            [client._initial_context, client._retry_context],
        )

    def test_live_dynamic_tls_can_fallback_to_presented_leaf_bundle(self):
        client = LeafFallbackEimClient(base_url="https://rsp.example.com")

        resolved_bundle = client._resolve_dynamic_ca_bundle_for_endpoint(
            "https://eim1.example.test/gsma/rsp2/asn1",
            trust_hint_ci_pkid="",
            initial_error=IOError("certificate verify failed"),
        )

        self.assertEqual(resolved_bundle, client._leaf_bundle_path)
        self.assertEqual(client.handshake_bundle_paths, [client._leaf_bundle_path])
        self.assertEqual(len(client.persisted_bundles), 1)
        self.assertEqual(
            client.persisted_bundles[0]["candidate_path"],
            client._leaf_bundle_path,
        )
        self.assertIn(
            "live TLS leaf certificate",
            client.persisted_bundles[0]["note"],
        )

    def test_live_certificate_form_a1_does_not_become_direct_tls_pin(self):
        orchestrator = SGP22Orchestrator(
            cfg=SimpleNamespace(),
            apdu_channel=None,
            profile_provider=None,
        )

        extracted = orchestrator._extract_direct_tls_subject_public_key_info(
            wrap_tlv("A1", b"\x30\x00")
        )

        self.assertEqual(extracted, b"")

    def test_live_direct_spki_form_a0_still_extracts_pin(self):
        orchestrator = SGP22Orchestrator(
            cfg=SimpleNamespace(),
            apdu_channel=None,
            profile_provider=None,
        )
        tls_key_material = bytes.fromhex(
            "301306072A8648CE3D020106082A8648CE3D03010703420004" + "22" * 64
        )

        extracted = orchestrator._extract_direct_tls_subject_public_key_info(
            wrap_tlv("A0", tls_key_material)
        )

        self.assertEqual(extracted, wrap_tlv("30", tls_key_material))

    def test_live_build_get_eim_package_tlv_supports_notify_and_rplmn(self):
        orchestrator = SGP22Orchestrator(
            cfg=SimpleNamespace(),
            apdu_channel=None,
            profile_provider=None,
        )

        payload = orchestrator._build_get_eim_package_tlv(
            "89049032000000000000000000000101",
            notify_state_change=True,
            state_change_cause=3,
            rplmn_bytes=bytes.fromhex("00F110"),
        )

        self.assertEqual(
            payload,
            bytes.fromhex(
                "BF4F1C5A1089049032000000000000000000000101"
                "8000"
                "810103"
                "820300F110"
            ),
        )

    def test_live_run_eim_poll_continues_after_intermediate_entry_failure(self):
        configured_data = wrap_tlv("BF3C", wrap_tlv("80", b"rsp.example.com"))
        eim_configuration = wrap_tlv(
            "BF55",
            b"".join(
                [
                    wrap_tlv(
                        "A0",
                        wrap_tlv(
                            "30",
                            b"".join(
                                [
                                    wrap_tlv("80", b"manager-1"),
                                    wrap_tlv("81", b"eim1.example.com"),
                                    wrap_tlv("82", b"\x01"),
                                ]
                            ),
                        ),
                    ),
                    wrap_tlv(
                        "A0",
                        wrap_tlv(
                            "30",
                            b"".join(
                                [
                                    wrap_tlv("80", b"manager-2"),
                                    wrap_tlv("81", b"eim2.example.com"),
                                    wrap_tlv("82", b"\x01"),
                                ]
                            ),
                        ),
                    ),
                    wrap_tlv(
                        "A0",
                        wrap_tlv(
                            "30",
                            b"".join(
                                [
                                    wrap_tlv("80", b"manager-3"),
                                    wrap_tlv("81", b"eim3.example.com"),
                                    wrap_tlv("82", b"\x01"),
                                ]
                            ),
                        ),
                    ),
                ]
            ),
        )
        provider = MixedFailureSweepProvider()
        apdu_channel = MinimalApduChannel(
            configured_data_response=configured_data,
            eim_configuration_response=eim_configuration,
            eid_response=wrap_tlv("5A", bytes.fromhex("89049032000000000000000000000101")),
        )
        cfg = SimpleNamespace(
            AID_ISD_R=bytes.fromhex("A0000005591010FFFFFFFF8900000100"),
            RESET_CARD_BEFORE_FLOW=False,
            EIM_MAX_POLL_ROUNDS=4,
        )
        orchestrator = SGP22Orchestrator(
            cfg=cfg,
            apdu_channel=apdu_channel,
            profile_provider=provider,
        )

        orchestrator.run_eim_poll(matching_id="MATCH-1")

        self.assertEqual(len(provider.poll_eim_calls), 3)
        self.assertEqual(provider.poll_eim_calls[0].eim_fqdn, "eim1.example.com")
        self.assertEqual(provider.poll_eim_calls[1].eim_fqdn, "eim2.example.com")
        self.assertEqual(provider.poll_eim_calls[2].eim_fqdn, "eim3.example.com")

    def test_live_run_eim_poll_reads_notifications_without_resetting_the_card(self):
        # End-to-end regression for the DOWNLOAD flow on an SGP.32 IoT
        # eUICC. BF28 ListNotifications draws 6985 because the card
        # carries only the SGP.32 ES10b function set (§5.1), and the
        # notification read must answer that by moving to BF2B on the same
        # channel -- not by replaying TERMINAL PROFILE, opening a
        # supplementary channel, or cold-resetting the transport. A reset
        # mid-poll unpowers the card, dropping the proactive session, the
        # logical channels and the eUICC's own ES10b state.
        configured_data = wrap_tlv("BF3C", wrap_tlv("80", b"rsp.example.com"))
        eim_configuration = wrap_tlv(
            "BF55",
            wrap_tlv(
                "A0",
                wrap_tlv(
                    "30",
                    b"".join(
                        [
                            wrap_tlv("80", b"manager-1"),
                            wrap_tlv("81", b"eim1.example.com"),
                            wrap_tlv("82", b"\x01"),
                        ]
                    ),
                ),
            ),
        )
        reset_calls = {"count": 0}
        fallback_log = "DOWNLOAD: RetrieveNotificationsList (BF28 fallback)"

        class Bf28UnsupportedApduChannel(MinimalApduChannel):
            def reset(self) -> bool:
                reset_calls["count"] += 1
                return True

            def send(self, apdu: bytes, log_name: str) -> bytes:
                if log_name == "DOWNLOAD: ListNotifications":
                    self.send_calls.append((log_name, apdu))
                    raise IOError("APDU Failed: 6985")
                if log_name == fallback_log:
                    self.send_calls.append((log_name, apdu))
                    return bytes.fromhex("BF2B02A000")
                return super().send(apdu, log_name)

        provider = MixedFailureSweepProvider()
        apdu_channel = Bf28UnsupportedApduChannel(
            configured_data_response=configured_data,
            eim_configuration_response=eim_configuration,
            eid_response=wrap_tlv("5A", bytes.fromhex("89049032000000000000000000000101")),
        )
        cfg = SimpleNamespace(
            AID_ISD_R=bytes.fromhex("A0000005591010FFFFFFFF8900000100"),
            RESET_CARD_BEFORE_FLOW=False,
            EIM_MAX_POLL_ROUNDS=4,
        )
        orchestrator = SGP22Orchestrator(
            cfg=cfg,
            apdu_channel=apdu_channel,
            profile_provider=provider,
        )

        orchestrator.run_eim_poll(matching_id="MATCH-1")

        kinds = [name for name, _ in apdu_channel.send_calls]
        self.assertIn("DOWNLOAD: ListNotifications", kinds)
        self.assertIn(fallback_log, kinds)
        self.assertEqual(reset_calls["count"], 0)
        # No recovery rung ran: every rung logs under a bracketed suffix.
        recovery_rungs = [
            name
            for name in kinds
            if ("ListNotifications" in name or "BF28 fallback" in name) and name.endswith("]")
        ]
        self.assertEqual(recovery_rungs, [])
        self.assertTrue(orchestrator._es10b_list_notifications_unsupported)
        self.assertIs(orchestrator._last_notification_sync_succeeded, True)

    def test_live_run_eim_poll_skips_no_package_entries_in_later_drain_rounds(self):
        configured_data = wrap_tlv("BF3C", wrap_tlv("80", b"rsp.example.com"))
        eim_configuration = wrap_tlv(
            "BF55",
            b"".join(
                [
                    wrap_tlv(
                        "A0",
                        wrap_tlv(
                            "30",
                            b"".join(
                                [
                                    wrap_tlv("80", b"manager-1"),
                                    wrap_tlv("81", b"eim1.example.com"),
                                    wrap_tlv("82", b"\x01"),
                                ]
                            ),
                        ),
                    ),
                    wrap_tlv(
                        "A0",
                        wrap_tlv(
                            "30",
                            b"".join(
                                [
                                    wrap_tlv("80", b"manager-2"),
                                    wrap_tlv("81", b"eim2.example.com"),
                                    wrap_tlv("82", b"\x01"),
                                ]
                            ),
                        ),
                    ),
                ]
            ),
        )
        provider = DrainRoundSkipProvider()
        apdu_channel = MinimalApduChannel(
            configured_data_response=configured_data,
            eim_configuration_response=eim_configuration,
            eid_response=wrap_tlv("5A", bytes.fromhex("89049032000000000000000000000101")),
        )
        cfg = SimpleNamespace(
            AID_ISD_R=bytes.fromhex("A0000005591010FFFFFFFF8900000100"),
            RESET_CARD_BEFORE_FLOW=False,
            EIM_MAX_POLL_ROUNDS=4,
            EIM_MAX_DRAIN_ROUNDS=3,
        )
        orchestrator = SGP22Orchestrator(
            cfg=cfg,
            apdu_channel=apdu_channel,
            profile_provider=provider,
        )
        relayed_packages = []

        def fake_relay(package_bytes, poll_round, package_index):
            relayed_packages.append((package_bytes, poll_round, package_index))
            return bytes.fromhex("BF3700")

        orchestrator._relay_eim_package_to_card = fake_relay

        orchestrator.run_eim_poll(matching_id="MATCH-1")

        self.assertEqual(
            [call.eim_fqdn for call in provider.poll_eim_calls],
            [
                "eim1.example.com",
                "eim2.example.com",
                "eim2.example.com",
            ],
        )
        self.assertEqual(len(provider.provide_eim_package_result_calls), 1)
        self.assertEqual(
            relayed_packages,
            [
                (bytes.fromhex("BF5103800101"), 1, 1),
            ],
        )

    def test_live_run_eim_poll_does_not_repoll_after_terminal_provide_result(self):
        configured_data = wrap_tlv("BF3C", wrap_tlv("80", b"rsp.example.com"))
        eim_configuration = wrap_tlv(
            "BF55",
            wrap_tlv(
                "A0",
                wrap_tlv(
                    "30",
                    b"".join(
                        [
                            wrap_tlv("80", b"manager-1"),
                            wrap_tlv("81", b"eim1.example.com"),
                            wrap_tlv("82", b"\x01"),
                        ]
                    ),
                ),
            ),
        )
        provider = TerminalProvideResultProvider()
        apdu_channel = MinimalApduChannel(
            configured_data_response=configured_data,
            eim_configuration_response=eim_configuration,
            eid_response=wrap_tlv("5A", bytes.fromhex("89049032000000000000000000000101")),
        )
        cfg = SimpleNamespace(
            AID_ISD_R=bytes.fromhex("A0000005591010FFFFFFFF8900000100"),
            RESET_CARD_BEFORE_FLOW=False,
            EIM_MAX_POLL_ROUNDS=4,
            EIM_MAX_DRAIN_ROUNDS=2,
        )
        orchestrator = SGP22Orchestrator(
            cfg=cfg,
            apdu_channel=apdu_channel,
            profile_provider=provider,
        )
        relayed_packages = []

        def fake_relay(package_bytes, poll_round, package_index):
            relayed_packages.append((package_bytes, poll_round, package_index))
            return bytes.fromhex("BF2D00")

        orchestrator._relay_eim_package_to_card = fake_relay

        orchestrator.run_eim_poll(matching_id="MATCH-1")

        self.assertEqual(len(provider.poll_eim_calls), 1)
        self.assertEqual(len(provider.provide_eim_package_result_calls), 1)
        self.assertEqual(
            relayed_packages,
            [
                (bytes.fromhex("BF5103800101"), 1, 1),
            ],
        )

    def test_live_run_eim_poll_drains_follow_up_provide_result_rounds(self):
        provider = SequencedPollProvider()
        orchestrator = SGP22Orchestrator(
            cfg=SimpleNamespace(),
            apdu_channel=None,
            profile_provider=provider,
        )
        relayed_packages = []

        def fake_relay(package_bytes, poll_round, package_index):
            relayed_packages.append((package_bytes, poll_round, package_index))
            if package_index == 1:
                return bytes.fromhex("BF3700")
            return bytes.fromhex("BF3701")

        orchestrator._relay_eim_package_to_card = fake_relay
        request = EimPollRequest(
            eim_fqdn="eim1.example.test",
            eim_id="manager-1",
            eim_id_type="1",
            counter_value="0",
            association_token="",
            supported_protocol="3",
            euicc_ci_pkid="",
            indirect_profile_download="0",
            euicc_configured_data="",
            eim_configuration_data="",
            eid="89049032000000000000000000000101",
            raw_body=bytes.fromhex("BF4F125A1089049032000000000000000000000101"),
        )

        orchestrator._run_single_eim_poll_round(request)

        self.assertEqual(len(provider.poll_eim_calls), 1)
        self.assertEqual(len(provider.provide_eim_package_result_calls), 2)
        self.assertEqual(provider.provide_eim_package_result_calls[0].transaction_id, "TX-1")
        self.assertEqual(provider.provide_eim_package_result_calls[1].transaction_id, "TX-2")
        self.assertEqual(
            relayed_packages,
            [
                (bytes.fromhex("BF5103800101"), 1, 1),
                (bytes.fromhex("BF5103800102"), 2, 1),
            ],
        )

    def test_live_run_eim_poll_repolls_after_acknowledged_package_result(self):
        provider = AcknowledgedPackageProvider()
        orchestrator = SGP22Orchestrator(
            cfg=SimpleNamespace(),
            apdu_channel=None,
            profile_provider=provider,
        )
        relayed_packages = []

        def fake_relay(package_bytes, poll_round, package_index):
            relayed_packages.append((package_bytes, poll_round, package_index))
            return bytes.fromhex("BF3700")

        orchestrator._relay_eim_package_to_card = fake_relay
        request = EimPollRequest(
            eim_fqdn="eim1.example.test",
            eim_id="manager-1",
            eim_id_type="1",
            counter_value="0",
            association_token="",
            supported_protocol="3",
            euicc_ci_pkid="",
            indirect_profile_download="0",
            euicc_configured_data="",
            eim_configuration_data="",
            eid="89049032000000000000000000000101",
            raw_body=bytes.fromhex("BF4F125A1089049032000000000000000000000101"),
        )

        orchestrator._run_single_eim_poll_round(request)

        self.assertEqual(len(provider.poll_eim_calls), 2)
        self.assertEqual(len(provider.provide_eim_package_result_calls), 1)
        self.assertEqual(provider.provide_eim_package_result_calls[0].transaction_id, "TX-ACK")
        self.assertEqual(provider.poll_eim_calls[1].transaction_id, "TX-ACK")
        self.assertEqual(
            relayed_packages,
            [
                (bytes.fromhex("BF5103800101"), 1, 1),
            ],
        )

    def test_live_run_eim_poll_repolls_after_empty_package_result_response(self):
        provider = EmptyResponsePackageProvider()
        orchestrator = SGP22Orchestrator(
            cfg=SimpleNamespace(),
            apdu_channel=None,
            profile_provider=provider,
        )
        relayed_packages = []

        def fake_relay(package_bytes, poll_round, package_index):
            relayed_packages.append((package_bytes, poll_round, package_index))
            return bytes.fromhex("BF5280")

        orchestrator._relay_eim_package_to_card = fake_relay
        request = EimPollRequest(
            eim_fqdn="eim1.esim.example.test",
            eim_id="manager-1",
            eim_id_type="1",
            counter_value="0",
            association_token="",
            supported_protocol="3",
            euicc_ci_pkid="",
            indirect_profile_download="0",
            euicc_configured_data="",
            eim_configuration_data="",
            eid="89049032000000000000000000000101",
            raw_body=bytes.fromhex("BF4F125A1089049032000000000000000000000101"),
        )

        orchestrator._run_single_eim_poll_round(request)

        self.assertEqual(len(provider.poll_eim_calls), 2)
        self.assertEqual(len(provider.provide_eim_package_result_calls), 1)
        self.assertEqual(provider.provide_eim_package_result_calls[0].transaction_id, "TX-EMPTY")
        self.assertEqual(provider.poll_eim_calls[1].transaction_id, "TX-EMPTY")
        self.assertEqual(
            relayed_packages,
            [
                (bytes.fromhex("BF5203800101"), 1, 1),
            ],
        )

    def test_live_install_preserves_bpp_section_framing_by_default(self):
        bf23_value = b"".join(
            [
                wrap_tlv("82", b"\x01"),
                wrap_tlv("80", b"\x10" * 8),
                wrap_tlv(
                    "A6",
                    b"".join(
                        [
                            wrap_tlv("80", b"\x88"),
                            wrap_tlv("81", b"\x10"),
                            wrap_tlv("84", b"HOST"),
                        ]
                    ),
                ),
                wrap_tlv("5F49", b"\x04" * 65),
                wrap_tlv("5F37", b"\x05" * 64),
            ]
        )
        a0_member = wrap_tlv("87", b"\xAA\xBB")
        a1_member = wrap_tlv("88", b"\x01" * 4)
        a3_first_member = wrap_tlv("86", b"\xCC")
        a3_second_member = wrap_tlv("86", b"\xDD")
        bpp_bytes = wrap_tlv(
            "BF36",
            wrap_tlv("BF23", bf23_value)
            + wrap_tlv("A0", a0_member)
            + wrap_tlv("A1", a1_member)
            + wrap_tlv("A3", a3_first_member + a3_second_member),
        )
        euicc_signed2 = wrap_tlv(
            "30",
            b"".join(
                [
                    wrap_tlv("80", b"\x10" * 8),
                    wrap_tlv("5F49", b"\x06" * 65),
                ]
            ),
        )
        prepare_download_ok = wrap_tlv("30", euicc_signed2 + wrap_tlv("5F37", b"\x07" * 64))
        prepare_download_response = wrap_tlv("BF21", wrap_tlv("A0", prepare_download_ok))

        apdu_channel = InstallCaptureApduChannel()
        orchestrator = SGP22Orchestrator(
            cfg=SimpleNamespace(
                AID_ISD_R=bytes.fromhex("A0000005591010FFFFFFFF8900000100"),
                BPP_INSTALL_USE_SECTION_FRAMING=True,
            ),
            apdu_channel=apdu_channel,
            profile_provider=None,
        )
        orchestrator.state.bpp_bytes = bpp_bytes
        orchestrator.state.prepare_download_response_b64 = base64.b64encode(prepare_download_response).decode("utf-8")

        # The capture channel answers every block without data, so no PIR arrives.
        with self.assertRaisesRegex(RuntimeError, "without a ProfileInstallationResult"):
            orchestrator._phase_install_package()

        load_calls = [call for call in apdu_channel.send_calls if call[0].startswith("DOWNLOAD: LoadBoundProfilePackage")]
        # BF23 (segment 1) fits in one block with the 0xFF chunk ceiling.
        self.assertEqual(load_calls[1][0], "DOWNLOAD: LoadBoundProfilePackage [2/7] [Block 0]")
        self.assertEqual(
            load_calls[1][1],
            bytes([0x80, 0xE2, 0x91, 0x00, len(wrap_tlv("A0", a0_member))]) + wrap_tlv("A0", a0_member) + b"\x00",
        )
        a1_header = bytes.fromhex("A1") + encode_der_length(len(a1_member))
        self.assertEqual(load_calls[2][0], "DOWNLOAD: LoadBoundProfilePackage [3/7] [Block 0]")
        self.assertEqual(
            load_calls[2][1],
            bytes([0x80, 0xE2, 0x91, 0x00, len(a1_header)]) + a1_header + b"\x00",
        )
        self.assertEqual(load_calls[3][0], "DOWNLOAD: LoadBoundProfilePackage [4/7] [Block 0]")
        self.assertEqual(
            load_calls[3][1],
            bytes([0x80, 0xE2, 0x91, 0x00, len(a1_member)]) + a1_member + b"\x00",
        )
        a3_header = bytes.fromhex("A3") + encode_der_length(len(a3_first_member + a3_second_member))
        self.assertEqual(load_calls[4][0], "DOWNLOAD: LoadBoundProfilePackage [5/7] [Block 0]")
        self.assertEqual(
            load_calls[4][1],
            bytes([0x80, 0xE2, 0x91, 0x00, len(a3_header)]) + a3_header + b"\x00",
        )
        self.assertEqual(load_calls[5][0], "DOWNLOAD: LoadBoundProfilePackage [6/7] [Block 0]")
        self.assertEqual(
            load_calls[5][1],
            bytes([0x80, 0xE2, 0x91, 0x00, len(a3_first_member)]) + a3_first_member + b"\x00",
        )
        self.assertEqual(load_calls[6][0], "DOWNLOAD: LoadBoundProfilePackage [7/7] [Block 0]")
        self.assertEqual(
            load_calls[6][1],
            bytes([0x80, 0xE2, 0x91, 0x00, len(a3_second_member)]) + a3_second_member + b"\x00",
        )

    def test_live_decode_prepare_download_response_extracts_nested_euicc_otpk_raw(self):
        orchestrator = SGP22Orchestrator(
            cfg=SimpleNamespace(),
            apdu_channel=None,
            profile_provider=None,
        )
        euicc_signed2 = wrap_tlv(
            "30",
            b"".join(
                [
                    wrap_tlv("80", b"\x10" * 8),
                    wrap_tlv("5F49", b"\x06" * 65),
                ]
            ),
        )
        prepare_download_ok = wrap_tlv("30", euicc_signed2 + wrap_tlv("5F37", b"\x07" * 64))
        prepare_download_response = wrap_tlv("BF21", wrap_tlv("A0", prepare_download_ok))

        decoded = orchestrator._decode_prepare_download_response_ok(prepare_download_response)

        self.assertEqual(decoded["transactionId"], b"\x10" * 8)
        self.assertEqual(decoded["euiccOtpk"], b"\x06" * 65)
        self.assertEqual(decoded["euiccOtpkRaw"], wrap_tlv("5F49", b"\x06" * 65))

    def test_live_prepare_download_uses_logical_channel_cla_when_active(self):
        apdu_channel = LogicalChannelCaptureApduChannel()
        orchestrator = SGP22Orchestrator(
            cfg=SimpleNamespace(
                AID_ISD_R=bytes.fromhex("A0000005591010FFFFFFFF8900000100"),
                ES10B_USE_LOGICAL_CHANNEL=True,
            ),
            apdu_channel=apdu_channel,
            profile_provider=None,
        )
        orchestrator._phase_connect()
        orchestrator._get_prepare_download_payload_from_provider = lambda smdp_address: b"\xAA"

        orchestrator._phase_prepare_download(smdp_address="rsp.example.com")

        self.assertEqual(len(apdu_channel.send_chunked_calls), 1)
        cla, ins, p1, p2_start, payload, log_name, chunk_size = apdu_channel.send_chunked_calls[0]
        self.assertEqual((cla, ins, p1, p2_start), (0x81, 0xE2, 0x91, 0x00))
        self.assertEqual(payload, b"\xAA")
        self.assertEqual(log_name, "DOWNLOAD: PrepareDownload")
        self.assertEqual(chunk_size, 0xFF)

    def test_live_install_uses_logical_channel_cla_when_active(self):
        bf23_value = b"".join(
            [
                wrap_tlv("82", b"\x01"),
                wrap_tlv("80", b"\x10" * 8),
                wrap_tlv(
                    "A6",
                    b"".join(
                        [
                            wrap_tlv("80", b"\x88"),
                            wrap_tlv("81", b"\x10"),
                            wrap_tlv("84", b"HOST"),
                        ]
                    ),
                ),
                wrap_tlv("5F49", b"\x04" * 65),
                wrap_tlv("5F37", b"\x05" * 64),
            ]
        )
        a0_member = wrap_tlv("87", b"\xAA\xBB")
        a1_member = wrap_tlv("88", b"\x01" * 4)
        a3_member = wrap_tlv("86", b"\xCC")
        bpp_bytes = wrap_tlv(
            "BF36",
            wrap_tlv("BF23", bf23_value)
            + wrap_tlv("A0", a0_member)
            + wrap_tlv("A1", a1_member)
            + wrap_tlv("A3", a3_member),
        )
        euicc_signed2 = wrap_tlv(
            "30",
            b"".join(
                [
                    wrap_tlv("80", b"\x10" * 8),
                    wrap_tlv("5F49", b"\x06" * 65),
                ]
            ),
        )
        prepare_download_ok = wrap_tlv("30", euicc_signed2 + wrap_tlv("5F37", b"\x07" * 64))
        prepare_download_response = wrap_tlv("BF21", wrap_tlv("A0", prepare_download_ok))
        apdu_channel = InstallCaptureApduChannel()
        orchestrator = SGP22Orchestrator(
            cfg=SimpleNamespace(
                AID_ISD_R=bytes.fromhex("A0000005591010FFFFFFFF8900000100"),
                BPP_INSTALL_USE_SECTION_FRAMING=True,
            ),
            apdu_channel=apdu_channel,
            profile_provider=None,
        )
        orchestrator._es10b_logical_channel = 1
        orchestrator.state.bpp_bytes = bpp_bytes
        orchestrator.state.prepare_download_response_b64 = base64.b64encode(prepare_download_response).decode("utf-8")

        # The capture channel answers every block without data, so no PIR arrives.
        with self.assertRaisesRegex(RuntimeError, "without a ProfileInstallationResult"):
            orchestrator._phase_install_package()

        load_calls = [call for call in apdu_channel.send_calls if call[0].startswith("DOWNLOAD: LoadBoundProfilePackage")]
        self.assertTrue(all(call[1][0] == 0x81 for call in load_calls))

    def test_phase_install_package_advances_progress_bar_per_segment_and_sync(self):
        """
        Regression: when a progress bar is supplied the live install
        phase must expand the total to cover every ES10b segment plus
        the trailing notification sync, so the sticky footer keeps
        moving instead of parking at 100 % while the segments stream
        in.
        """

        class _FakeProgressBar:
            def __init__(self, total: int) -> None:
                self.total = int(total)
                self.completed = 0
                self.advance_calls: list[tuple[str, int]] = []
                self.set_total_calls: list[int] = []

            def set_total(self, new_total: int) -> None:
                self.total = int(new_total)
                self.set_total_calls.append(int(new_total))
                if self.completed > self.total:
                    self.completed = self.total

            def advance(self, label: str = "", count: int = 1) -> None:
                step_count = int(count)
                if step_count < 0:
                    step_count = 0
                self.completed = self.completed + step_count
                if self.completed > self.total:
                    self.completed = self.total
                self.advance_calls.append((str(label or ""), step_count))

        apdu_channel = InstallCaptureApduChannel()
        orchestrator = SGP22Orchestrator(
            cfg=SimpleNamespace(
                AID_ISD_R=bytes.fromhex("A0000005591010FFFFFFFF8900000100"),
            ),
            apdu_channel=apdu_channel,
            profile_provider=None,
        )
        orchestrator.state.bpp_bytes = b"\x01\x02\x03"
        orchestrator._segment_bound_profile_package = lambda _: [b"\xAA", b"\xBB", b"\xCC"]
        # SGP.22 v3.1 §2.5.6: the last segment is answered with a successful PIR.
        success_pir = wrap_tlv(
            "BF37",
            wrap_tlv(
                "BF27",
                wrap_tlv("80", b"\x10" * 16)
                + wrap_tlv(
                    "A2",
                    wrap_tlv(
                        "A0",
                        wrap_tlv("4F", bytes.fromhex("A0000005591010FFFFFFFF8900001100"))
                        + wrap_tlv("04", bytes.fromhex("3007A0053003800100")),
                    ),
                ),
            )
            + wrap_tlv("5F37", b"\x22" * 64),
        )
        orchestrator._send_personalization_store_data = (
            lambda segment, *_a, **_kw: success_pir if segment == b"\xCC" else b""
        )
        orchestrator._sync_pending_notifications = lambda *_a, **_kw: None
        orchestrator._inspect_install_bootstrap = lambda _segments: None

        # Caller has advanced 6 pre-install slots (connect..get-bpp).
        bar = _FakeProgressBar(total=6)
        bar.completed = 6

        result = orchestrator._phase_install_package(bar)

        self.assertTrue(result)
        advance_labels = [label for label, _count in bar.advance_calls]
        self.assertEqual(
            advance_labels,
            [
                "install segment 1/3",
                "install segment 2/3",
                "install segment 3/3",
                "sync notifications",
            ],
        )
        self.assertIn(10, bar.set_total_calls)
        # 6 pre-install slots + 3 segments + 1 sync = 10 → counter
        # must land at 100 % only after the final sync advance.
        self.assertEqual(bar.total, 10)
        self.assertEqual(bar.completed, 10)

    def test_should_retry_with_stk_bootstrap_covers_channel_fault_class(self):
        """
        SGP.22 §5.7.10 + ETSI TS 102 221 §11.1.17: 6985 / 6E00 / 6881 /
        6882 are the recoverable status-word class for an ISD-R binding
        that has been invalidated by a profile state change. All four
        flow through the same logical-channel-recovery → STK-mode-fallback
        chain in ``_send_es10b_store_data``.
        """
        should_retry = SGP22Orchestrator._should_retry_with_stk_bootstrap
        self.assertTrue(should_retry(IOError("APDU Failed: 6985")))
        self.assertTrue(should_retry(IOError("APDU Failed: 6E00")))
        self.assertTrue(should_retry(IOError("APDU Failed: 6881")))
        self.assertTrue(should_retry(IOError("APDU Failed: 6882")))
        self.assertTrue(should_retry(IOError("apdu failed: 6e00")))
        self.assertFalse(should_retry(IOError("APDU Failed: 6A82")))
        self.assertFalse(should_retry(IOError("something else entirely")))

    def test_list_pending_notifications_recovers_via_fresh_logical_channel(self):
        """
        Regression for the ``EnableProfile`` → notification-read cascade
        observed on a freshly inserted card:

        * BF28 on the base channel returns 6E00 (CLA not supported on
          this channel -- the supplementary CH was dropped during the
          profile state change).
        * BF2B, probed on the same channel, is refused too, so the
          failure is the ES10b session and not the card's function set.
        * Only then may the orchestrator open a fresh logical channel via
          MANAGE CHANNEL, SELECT ISD-R on the new channel, and replay the
          StoreData with the matching CLA.
        """
        send_log: list[tuple[str, str]] = []
        fallback_log = "DOWNLOAD: RetrieveNotificationsList (BF28 fallback)"
        attempts = {"count": 0}

        def fake_send(apdu: bytes, log_name: str = "") -> bytes:
            send_log.append((apdu.hex().upper(), log_name))
            if apdu[:2].hex().upper() == "0070":
                if apdu[2] == 0x00:
                    return b"\x01\x90\x00"
                return b""
            if apdu[1] == 0xA4:
                return b""
            if apdu[1] == 0xE2:
                attempts["count"] += 1
                if attempts["count"] <= 3:
                    raise IOError("APDU Failed: 6E00")
                return bytes.fromhex("BF2B02A000")
            return b""

        reset_calls = {"count": 0}

        def fake_reset() -> bool:
            reset_calls["count"] += 1
            return True

        apdu_channel = SimpleNamespace(send=fake_send, reset=fake_reset)
        orchestrator = SGP22Orchestrator(
            cfg=SimpleNamespace(
                AID_ISD_R=bytes.fromhex("A0000005591010FFFFFFFF8900000100"),
            ),
            apdu_channel=apdu_channel,
            profile_provider=None,
        )

        result = orchestrator._list_pending_notifications_with_context_recovery()

        self.assertEqual(result, bytes.fromhex("BF2802A000"))
        # BF28, the BF2B probe, the ladder's own first BF2B, then [CH1].
        self.assertEqual(attempts["count"], 4)
        # 6E00 is the card answering, so the channel is rebuilt without
        # power-cycling the card.
        self.assertEqual(reset_calls["count"], 0)
        self.assertEqual(orchestrator._es10b_logical_channel, 0)
        # BF2B answered only after the channel was rebuilt, which says
        # nothing about whether the card implements BF28.
        self.assertFalse(orchestrator._es10b_list_notifications_unsupported)

        kinds = [entry[1] for entry in send_log]
        self.assertIn("DOWNLOAD: ListNotifications", kinds)
        self.assertTrue(all(name.startswith(fallback_log) for name in kinds[1:]))
        self.assertTrue(any("OPEN LOGICAL CHANNEL" in name for name in kinds))
        self.assertTrue(any("SELECT ISD-R CH1" in name for name in kinds))
        self.assertTrue(any(name.endswith("[TERMINAL CAPABILITY]") for name in kinds))
        self.assertTrue(any("STATUS CH0" in name for name in kinds))
        self.assertTrue(any(name.endswith("[CH1]") for name in kinds))
        self.assertTrue(any("CLOSE LOGICAL CHANNEL 1" in name for name in kinds))
        # TS 102 223 v18.3 §5.1 sends the profile download (TERMINAL PROFILE)
        # in the UICC initialization procedure; this rung runs on a card
        # session that is still alive.
        self.assertEqual([name for name in kinds if "TERMINAL PROFILE" in name], [])

    def test_recovery_channel_rung_keeps_the_cached_logical_channel(self):
        # The cascade ran to the fresh-channel rung without a power cycle,
        # so CH1 is still open on the card with ISD-R selected. Forgetting
        # it would send every later ES10b command to the basic channel,
        # which is the session loss this ladder is supposed to avoid.
        send_log: list[str] = []
        reset_calls = {"count": 0}

        def fake_send(apdu: bytes, log_name: str = "") -> bytes:
            send_log.append(log_name)
            if log_name == "CMD: Probe":
                raise IOError("APDU Failed: 6985")
            if log_name == "CMD: Probe [ACTIVE CH1]":
                raise IOError("APDU Failed: 6985")
            if log_name == "CMD: Probe [OPEN LOGICAL CHANNEL]":
                return b"\x02"
            if log_name == "CMD: Probe [CH2]":
                return bytes.fromhex("BF2000")
            return b""

        def fake_reset() -> bool:
            reset_calls["count"] += 1
            return True

        orchestrator = SGP22Orchestrator(
            cfg=SimpleNamespace(
                AID_ISD_R=bytes.fromhex("A0000005591010FFFFFFFF8900000100"),
            ),
            apdu_channel=SimpleNamespace(send=fake_send, reset=fake_reset),
            profile_provider=None,
        )
        orchestrator._es10b_logical_channel = 1

        result = orchestrator._send_es10b_store_data(
            bytes.fromhex("BF2000"),
            "CMD: Probe",
            allow_stk_retry=True,
        )

        self.assertEqual(result, bytes.fromhex("BF2000"))
        self.assertEqual(reset_calls["count"], 0)
        self.assertEqual(orchestrator._es10b_logical_channel, 1)
        self.assertIn("CMD: Probe [CLOSE LOGICAL CHANNEL 2]", send_log)
        # The next command still addresses CH1, not the basic channel.
        self.assertEqual(orchestrator._current_es10b_store_data_cla(), 0x81)

    def test_transport_link_failure_predicate_gates_the_card_power_cycle(self):
        # The predicate is what decides whether a recovery may unpower the
        # card, so both directions are pinned. Only positive evidence of a
        # link fault qualifies: a status word and a protocol complaint
        # both come from a card that is still answering.
        class FakePyscardError(Exception):
            pass

        FakePyscardError.__module__ = "smartcard.Exceptions"

        orchestrator = SGP22Orchestrator(
            cfg=SimpleNamespace(
                AID_ISD_R=bytes.fromhex("A0000005591010FFFFFFFF8900000100"),
            ),
            apdu_channel=SimpleNamespace(send=lambda *_a, **_kw: b"", reset=lambda: True),
            profile_provider=None,
        )

        for label, error in (
            ("pyscard exception", FakePyscardError("card was removed")),
            ("disconnected channel", IOError("PC/SC channel is disconnected.")),
        ):
            with self.subTest(link_fault=label):
                self.assertTrue(orchestrator._is_transport_link_failure(error))

        for label, error in (
            ("status word", IOError("APDU Failed: 6985")),
            ("composed status words", RuntimeError("failed (APDU Failed: 6985); retry failed: APDU Failed: 6E00")),
            ("protocol complaint", RuntimeError("Logical channel open did not return a channel number.")),
        ):
            with self.subTest(card_answered=label):
                self.assertFalse(orchestrator._is_transport_link_failure(error))

    def test_list_pending_notifications_primes_active_logical_channel_first(self):
        send_log: list[tuple[str, str]] = []
        fallback_log = "DOWNLOAD: RetrieveNotificationsList (BF28 fallback)"
        attempts = {"count": 0}

        def fake_send(apdu: bytes, log_name: str = "") -> bytes:
            send_log.append((apdu.hex().upper(), log_name))
            if log_name == "DOWNLOAD: ListNotifications":
                attempts["count"] += 1
                raise IOError("APDU Failed: 6985")
            if log_name == fallback_log:
                raise IOError("APDU Failed: 6985")
            if log_name.endswith("[OPEN LOGICAL CHANNEL]"):
                raise AssertionError("active channel recovery should run before opening a new channel")
            if log_name == f"{fallback_log} [ACTIVE CH1]":
                return bytes.fromhex("BF2B02A000")
            return b""

        reset_calls = {"count": 0}

        def fake_reset() -> bool:
            reset_calls["count"] += 1
            return True

        apdu_channel = SimpleNamespace(send=fake_send, reset=fake_reset)
        orchestrator = SGP22Orchestrator(
            cfg=SimpleNamespace(
                AID_ISD_R=bytes.fromhex("A0000005591010FFFFFFFF8900000100"),
            ),
            apdu_channel=apdu_channel,
            profile_provider=None,
        )
        orchestrator._es10b_logical_channel = 1

        result = orchestrator._list_pending_notifications_with_context_recovery()

        self.assertEqual(result, bytes.fromhex("BF2802A000"))
        self.assertEqual(attempts["count"], 1)
        self.assertEqual(reset_calls["count"], 0)
        self.assertEqual(orchestrator._es10b_logical_channel, 1)
        kinds = [entry[1] for entry in send_log]
        self.assertEqual(
            kinds,
            [
                "DOWNLOAD: ListNotifications",
                fallback_log,
                fallback_log,
                f"{fallback_log} [TERMINAL CAPABILITY]",
                f"{fallback_log} [STATUS CH0]",
                f"{fallback_log} [ACTIVE CH1]",
            ],
        )
        self.assertEqual(bytes.fromhex(send_log[-1][0])[:2], bytes.fromhex("81E2"))

    def test_list_pending_notifications_falls_through_to_bf2b_without_touching_the_session(self):
        # SGP.32's ES10b function table carries RetrieveNotificationsList
        # and no ListNotification, so an IoT eUICC refuses BF28 while
        # ES10b is healthy. That is a function-set fact, not a broken
        # session: the read falls straight through to BF2B on the same
        # channel. No TERMINAL PROFILE replay, no extra logical channel,
        # and above all no cold reset -- power-cycling the card mid-poll
        # drops the proactive session and the eUICC's own ES10b state.
        send_log: list[str] = []
        fallback_log = "DOWNLOAD: RetrieveNotificationsList (BF28 fallback)"
        reset_calls = {"count": 0}

        def fake_send(apdu: bytes, log_name: str = "") -> bytes:
            send_log.append(log_name)
            if log_name == "DOWNLOAD: ListNotifications":
                raise IOError("APDU Failed: 6985")
            if log_name == fallback_log:
                return bytes.fromhex("BF2B02A000")
            return b""

        def fake_reset() -> bool:
            reset_calls["count"] += 1
            return True

        apdu_channel = SimpleNamespace(send=fake_send, reset=fake_reset)
        orchestrator = SGP22Orchestrator(
            cfg=SimpleNamespace(
                AID_ISD_R=bytes.fromhex("A0000005591010FFFFFFFF8900000100"),
            ),
            apdu_channel=apdu_channel,
            profile_provider=None,
        )
        orchestrator._es10b_logical_channel = 1
        orchestrator._phase_connect_complete = True

        result = orchestrator._list_pending_notifications_with_context_recovery()

        self.assertEqual(result, bytes.fromhex("BF2802A000"))
        self.assertEqual(send_log, ["DOWNLOAD: ListNotifications", fallback_log])
        self.assertEqual(reset_calls["count"], 0)
        self.assertEqual(orchestrator._es10b_logical_channel, 1)
        self.assertTrue(orchestrator._phase_connect_complete)
        self.assertTrue(orchestrator._es10b_list_notifications_unsupported)

        # The latch holds for the rest of the session: no second BF28.
        send_log.clear()
        orchestrator._list_pending_notifications_with_context_recovery()
        self.assertEqual(send_log, [fallback_log])

    def test_list_pending_notifications_raises_when_bf2b_body_is_unreadable(self):
        # SGP.22 §5.6.4: an unreadable queue must not decode to an empty
        # one. _sync_pending_notifications turns the raised error into
        # _last_notification_sync_succeeded = False, which is what stops
        # the console auto-clear from deleting unforwarded notifications.
        fallback_log = "DOWNLOAD: RetrieveNotificationsList (BF28 fallback)"

        for label, bf2b_response in (
            ("result error", bytes.fromhex("BF2B0381017F")),
            ("unknown notificationList tag", bytes.fromhex("BF2B03A10100")),
            ("empty body", b""),
        ):
            with self.subTest(bf2b=label):

                def fake_send(apdu: bytes, log_name: str = "", _body=bf2b_response) -> bytes:
                    if log_name == "DOWNLOAD: ListNotifications":
                        raise IOError("APDU Failed: 6985")
                    if log_name == fallback_log:
                        return _body
                    return b""

                orchestrator = SGP22Orchestrator(
                    cfg=SimpleNamespace(
                        AID_ISD_R=bytes.fromhex("A0000005591010FFFFFFFF8900000100"),
                    ),
                    apdu_channel=SimpleNamespace(send=fake_send, reset=lambda: True),
                    profile_provider=None,
                )

                with self.assertRaises(RuntimeError):
                    orchestrator._list_pending_notifications_with_context_recovery()

    def test_list_pending_notifications_accepts_the_application_60_list_tag(self):
        # SGP.22 §5.7.12 notificationList also appears under the
        # application-class 60 encoding; harvesting only A0 would read a
        # populated queue as an empty one and release the auto-clear.
        metadata = wrap_tlv("BF2F", wrap_tlv("80", bytes([0x00, 0x6A])))
        bf2b_response = wrap_tlv("BF2B", wrap_tlv("60", wrap_tlv("BF37", metadata)))
        fallback_log = "DOWNLOAD: RetrieveNotificationsList (BF28 fallback)"

        def fake_send(apdu: bytes, log_name: str = "") -> bytes:
            if log_name == "DOWNLOAD: ListNotifications":
                raise IOError("APDU Failed: 6985")
            if log_name == fallback_log:
                return bf2b_response
            return b""

        orchestrator = SGP22Orchestrator(
            cfg=SimpleNamespace(
                AID_ISD_R=bytes.fromhex("A0000005591010FFFFFFFF8900000100"),
            ),
            apdu_channel=SimpleNamespace(send=fake_send, reset=lambda: True),
            profile_provider=None,
        )

        result = orchestrator._list_pending_notifications_with_context_recovery()

        self.assertEqual(result, wrap_tlv("BF28", wrap_tlv("A0", metadata)))

    def test_active_logical_channel_failure_keeps_error_context(self):
        send_log: list[tuple[str, str]] = []

        def fake_send(apdu: bytes, log_name: str = "") -> bytes:
            send_log.append((apdu.hex().upper(), log_name))
            if log_name == "DOWNLOAD: ListNotifications":
                raise IOError("APDU Failed: 6985")
            if log_name == "DOWNLOAD: ListNotifications [ACTIVE CH1]":
                raise IOError("APDU Failed: 6985 active")
            if log_name == "DOWNLOAD: ListNotifications [OPEN LOGICAL CHANNEL]":
                return b"\x01"
            if log_name == "DOWNLOAD: ListNotifications [CH1]":
                raise IOError("APDU Failed: 6985 logical")
            if log_name == "DOWNLOAD: ListNotifications [STK MODE BASIC]":
                raise IOError("APDU Failed: 6985 stk")
            return b""

        apdu_channel = SimpleNamespace(send=fake_send, reset=lambda: True)
        orchestrator = SGP22Orchestrator(
            cfg=SimpleNamespace(
                AID_ISD_R=bytes.fromhex("A0000005591010FFFFFFFF8900000100"),
            ),
            apdu_channel=apdu_channel,
            profile_provider=None,
        )
        orchestrator._es10b_logical_channel = 1

        with self.assertRaises(RuntimeError) as raised:
            orchestrator._send_es10b_store_data(
                bytes.fromhex("BF2800"),
                "DOWNLOAD: ListNotifications",
                allow_stk_retry=True,
            )

        error_text = str(raised.exception)
        self.assertIn("active channel retry failed: APDU Failed: 6985 active", error_text)
        self.assertIn("logical channel retry failed: APDU Failed: 6985 logical", error_text)
        self.assertIn("STK mode retry failed: APDU Failed: 6985 stk", error_text)

    def test_retrieve_notification_request_encodes_high_bit_sequence_as_positive_integer(self):
        orchestrator = SGP22Orchestrator(
            cfg=SimpleNamespace(
                AID_ISD_R=bytes.fromhex("A0000005591010FFFFFFFF8900000100"),
            ),
            apdu_channel=SimpleNamespace(send=lambda *_args, **_kwargs: b"", reset=lambda: True),
            profile_provider=None,
        )

        payload = orchestrator._build_retrieve_notification_request_payload(188)

        self.assertEqual(payload, bytes.fromhex("BF2B06A004800200BC"))

    def _package_data_orchestrator(self, responses: dict[str, bytes]):
        """A live orchestrator whose ES10b reads are answered from *responses*."""
        orchestrator = SGP22Orchestrator(
            cfg=SimpleNamespace(
                AID_ISD_R=bytes.fromhex("A0000005591010FFFFFFFF8900000100"),
            ),
            apdu_channel=SimpleNamespace(send=lambda *_args, **_kwargs: b"", reset=lambda: True),
            profile_provider=None,
        )
        requests: list[tuple[str, bytes]] = []

        def _retrieve(payload: bytes, log_name: str) -> bytes:
            requests.append((log_name, payload))
            for marker, response in responses.items():
                if marker in log_name:
                    return response
            return b""

        orchestrator._retrieve_es10b_data = _retrieve
        return orchestrator, requests

    def test_package_data_request_filters_package_results_by_sequence_number(self):
        wanted = _euicc_package_result_entry(2)
        other = _euicc_package_result_entry(3)
        orchestrator, requests = self._package_data_orchestrator(
            {"RetrieveEuiccPackageResults": wrap_tlv("BF2B", wrap_tlv("A2", wanted + other))}
        )
        package = wrap_tlv(
            "BF52",
            wrap_tlv("5C", bytes.fromhex("A2")) + wrap_tlv("A2", wrap_tlv("80", b"\x02")),
        )

        response = orchestrator._build_package_data_response(parse_eim_package(package), "EIM")

        self.assertIn(wrap_tlv("A2", wanted), response)
        self.assertNotIn(other, response)
        self.assertEqual(len(requests), 1)
        self.assertEqual(requests[0][1], bytes.fromhex("BF2B04A0028200"))

    def test_package_data_request_selects_notifications_by_management_operation(self):
        notification_item = wrap_tlv("A0", wrap_tlv("BF2F", wrap_tlv("80", b"\x02")))
        orchestrator, requests = self._package_data_orchestrator(
            {"RetrieveNotificationsList": wrap_tlv("BF2B", notification_item)}
        )
        package = wrap_tlv(
            "BF52",
            wrap_tlv("5C", bytes.fromhex("A0"))
            + wrap_tlv("A1", wrap_tlv("81", bytes.fromhex("0640"))),
        )

        response = orchestrator._build_package_data_response(parse_eim_package(package), "EIM")

        self.assertIn(notification_item, response)
        self.assertEqual(len(requests), 1)
        self.assertEqual(requests[0][1], bytes.fromhex("BF2B06A00481020640"))

    def test_live_notification_sync_falls_back_to_bf2b_after_bf28_6a88(self):
        pending_notification = wrap_tlv(
            "BF37",
            wrap_tlv(
                "BF27",
                b"".join(
                    [
                        wrap_tlv("80", bytes.fromhex("0100000000000345")),
                        wrap_tlv(
                            "BF2F",
                            b"".join(
                                [
                                    wrap_tlv("80", b"\x6A"),
                                    wrap_tlv("81", bytes.fromhex("0780")),
                                    wrap_tlv("0C", b"dpp1.example.test"),
                                    wrap_tlv("5A", bytes.fromhex("98010300003017672747")),
                                ]
                            ),
                        ),
                        wrap_tlv("06", bytes.fromhex("2B0601040183A40F0104")),
                        wrap_tlv("A2", bytes.fromhex("A106800105810108")),
                    ]
                ),
            )
            + wrap_tlv("5F37", b"\x44" * 64),
        )
        notification_retrieve_response = wrap_tlv(
            "BF2B",
            wrap_tlv("A0", pending_notification),
        )
        apdu_channel = MinimalApduChannel(
            configured_data_response=wrap_tlv("BF3C", wrap_tlv("80", b"rsp.example.com")),
            eim_configuration_response=wrap_tlv("BF55", b""),
            eid_response=wrap_tlv("5A", bytes.fromhex("89049032000000000000000000000101")),
        )
        original_send = apdu_channel.send

        def send_with_bf28_6a88(apdu: bytes, log_name: str) -> bytes:
            if log_name == "DOWNLOAD: ListNotifications":
                apdu_channel.send_calls.append((log_name, apdu))
                raise IOError("APDU Failed: 6A88")
            if log_name == "DOWNLOAD: RetrieveNotificationsList (BF28 fallback)":
                apdu_channel.send_calls.append((log_name, apdu))
                return notification_retrieve_response
            if log_name == "DOWNLOAD: RetrieveNotification [106]":
                apdu_channel.send_calls.append((log_name, apdu))
                return notification_retrieve_response
            if log_name == "DOWNLOAD: RemoveNotificationFromList [106]":
                apdu_channel.send_calls.append((log_name, apdu))
                return bytes.fromhex("BF3000")
            return original_send(apdu, log_name)

        class NotificationProvider:
            def __init__(self):
                self.handle_notification_calls = []

            def handle_notification(self, request):
                self.handle_notification_calls.append(request)
                return {}

        provider = NotificationProvider()
        orchestrator = SGP22Orchestrator(
            cfg=SimpleNamespace(
                AID_ISD_R=bytes.fromhex("A0000005591010FFFFFFFF8900000100"),
            ),
            apdu_channel=apdu_channel,
            profile_provider=provider,
        )
        apdu_channel.send = send_with_bf28_6a88

        orchestrator._sync_pending_notifications()

        self.assertEqual(len(provider.handle_notification_calls), 1)
        expected_notification = base64.b64encode(pending_notification).decode("utf-8")
        self.assertEqual(provider.handle_notification_calls[0].pending_notification, expected_notification)
        send_logs = [entry[0] for entry in apdu_channel.send_calls]
        self.assertIn("DOWNLOAD: RetrieveNotificationsList (BF28 fallback)", send_logs)
        self.assertIn("DOWNLOAD: RetrieveNotification [106]", send_logs)
        self.assertIn("DOWNLOAD: RemoveNotificationFromList [106]", send_logs)
        self.assertIs(orchestrator._last_notification_sync_succeeded, True)

    def test_sync_pending_notifications_marks_failure_when_listnotifications_unrecoverable(self):
        """
        SGP.22 §5.6.4: pending profile-state notifications MUST be
        forwarded to the recipient SM-DP+ before the LPA removes them
        from the eUICC queue. When listNotifications cannot complete,
        the orchestrator records the outcome on
        ``_last_notification_sync_succeeded`` so the console layer can
        suppress the post-command auto-clear and preserve the queue
        for a later sweep.
        """
        provider = SimpleNamespace(handle_notification=lambda *_a, **_kw: {})

        def always_fail(*_args, **_kwargs):
            raise IOError("APDU Failed: 6985")

        apdu_channel = SimpleNamespace(send=always_fail, reset=lambda: True)

        orchestrator = SGP22Orchestrator(
            cfg=SimpleNamespace(
                AID_ISD_R=bytes.fromhex("A0000005591010FFFFFFFF8900000100"),
            ),
            apdu_channel=apdu_channel,
            profile_provider=provider,
        )

        orchestrator._sync_pending_notifications(b"")

        self.assertIs(orchestrator._last_notification_sync_succeeded, False)

    def test_sync_pending_notifications_marks_success_on_empty_queue(self):
        """Empty queue still counts as a successful sync round-trip."""
        provider = SimpleNamespace(handle_notification=lambda *_a, **_kw: {})

        def respond(apdu: bytes, log_name: str = "") -> bytes:
            if apdu[1] == 0xE2:
                return b"\xBF\x28\x02\x30\x00"
            return b""

        apdu_channel = SimpleNamespace(send=respond, reset=lambda: True)

        orchestrator = SGP22Orchestrator(
            cfg=SimpleNamespace(
                AID_ISD_R=bytes.fromhex("A0000005591010FFFFFFFF8900000100"),
            ),
            apdu_channel=apdu_channel,
            profile_provider=provider,
        )

        orchestrator._sync_pending_notifications(b"")

        self.assertIs(orchestrator._last_notification_sync_succeeded, True)


if __name__ == "__main__":
    unittest.main()
