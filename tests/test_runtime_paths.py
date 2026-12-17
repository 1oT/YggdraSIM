# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

import importlib
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yggdrasim_common.runtime_paths as runtime_paths
from SCP11.relay.config import SGPConfig as RelayConfig
from SCP11.live.es9_client import Es9LikeClient
from SCP11.eim_local.config import EimLocalConfig
from SCP11.live.config import SGPConfig as LiveRelayConfig
from SCP11.local_access.config import LocalAccessConfig
from SCP11.local_access.session import LocalIsdrSession
from SCP11.test.config import SGPConfig as CompatibilityRelayConfig


class _DummyApduChannel:
    def send(self, _apdu: bytes, _log_name: str) -> bytes:
        return b""


class FrozenRuntimePathTests(unittest.TestCase):
    def _frozen_patches(self, runtime_root: Path):
        executable_path = runtime_root.parent / "bin" / "YggdraSIM"
        executable_path.parent.mkdir(parents=True, exist_ok=True)
        executable_path.write_text("", encoding="utf-8")
        return (
            mock.patch.object(sys, "frozen", True, create=True),
            mock.patch.object(sys, "executable", str(executable_path)),
            mock.patch.dict(
                os.environ,
                {runtime_paths.RUNTIME_ROOT_ENV: str(runtime_root)},
                clear=False,
            ),
        )

    def test_runtime_root_uses_override_for_frozen_build(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            runtime_root = Path(temp_dir) / "portable-data"
            patch_frozen, patch_executable, patch_env = self._frozen_patches(runtime_root)
            with patch_frozen, patch_executable, patch_env:
                resolved = runtime_paths.runtime_root()
            self.assertEqual(resolved, str(runtime_root))
            self.assertTrue(runtime_root.is_dir())

    def test_local_access_config_seeds_writable_runtime_tree_when_frozen(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            runtime_root = Path(temp_dir) / "runtime"
            patch_frozen, patch_executable, patch_env = self._frozen_patches(runtime_root)
            with patch_frozen, patch_executable, patch_env:
                cfg = LocalAccessConfig()
            self.assertEqual(cfg.CERTS_DIR, str(runtime_root / "Workspace" / "LocalSMDPP" / "certs"))
            self.assertEqual(
                cfg.SGP26_VALID_CERT_DIR,
                str(runtime_root / "Workspace" / "SCP11" / "SGP.26_test_Certs" / "Valid Test Cases"),
            )
            self.assertTrue((runtime_root / "Workspace" / "LocalSMDPP" / "certs").is_dir())
            self.assertTrue((runtime_root / "Workspace" / "LocalSMDPP" / "profile").is_dir())
            # The workspace tree is created; its contents are not asserted.
            # The SGP.26 material is operator-supplied and untracked, so a
            # clean checkout seeds an empty directory and _copy_file_if_missing
            # returns without copying.
            self.assertTrue(
                (
                    runtime_root
                    / "Workspace"
                    / "SCP11"
                    / "SGP.26_test_Certs"
                    / "Valid Test Cases"
                ).is_dir()
            )
            self.assertTrue((runtime_root / "Workspace" / "LocalSMDPP" / "profile" / "test_profile.txt").exists())
            self.assertTrue(
                (
                    runtime_root
                    / "Workspace"
                    / "LocalSMDPP"
                    / "profile"
                    / "metadata"
                    / "default_profile_metadata.json"
                ).exists()
            )

    def test_scp03_config_seeds_shared_workspace_files_only_after_explicit_init(self) -> None:
        import SCP03.config as scp03_config

        with tempfile.TemporaryDirectory() as temp_dir:
            runtime_root = Path(temp_dir) / "runtime"
            patch_frozen, patch_executable, patch_env = self._frozen_patches(runtime_root)
            try:
                with patch_frozen, patch_executable, patch_env:
                    importlib.reload(scp03_config)
                    self.assertEqual(
                        Path(scp03_config.Config.CONFIG_DIR),
                        runtime_root / "Workspace" / "SCP03",
                    )
                    self.assertEqual(
                        Path(scp03_config.Config.AID_FILE),
                        runtime_root / "Workspace" / "SCP03" / "aid.txt",
                    )
                    self.assertFalse((runtime_root / "Workspace" / "SCP03" / "keys.ini").exists())
                    scp03_config.Config.initialize_workspace()
                    self.assertTrue((runtime_root / "Workspace" / "SCP03" / "keys.ini").exists())
                    self.assertTrue((runtime_root / "Workspace" / "SCP03" / "fids.txt").exists())
                    self.assertTrue((runtime_root / "Workspace" / "SCP03" / "aid.txt").exists())
                    self.assertTrue((runtime_root / "Workspace" / "SCP03" / "binds.json").exists())
            finally:
                importlib.reload(scp03_config)

    def test_scp11_relay_configs_use_system_trust_without_seeding_test_certs_when_frozen(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            runtime_root = Path(temp_dir) / "runtime"
            patch_frozen, patch_executable, patch_env = self._frozen_patches(runtime_root)
            with patch_frozen, patch_executable, patch_env:
                relay_cfg = RelayConfig()
                live_cfg = LiveRelayConfig()
                test_cfg = CompatibilityRelayConfig()
            self.assertEqual(live_cfg.CERT_PATH_AUTH, str(runtime_root / "Workspace" / "SCP11" / "live" / "CERT.DPauth.ECDSA.der"))
            self.assertEqual(relay_cfg.CERT_PATH_AUTH, live_cfg.CERT_PATH_AUTH)
            self.assertEqual(test_cfg.CERT_PATH_AUTH, live_cfg.CERT_PATH_AUTH)
            self.assertEqual(relay_cfg.ES9_CA_BUNDLE_PATH, "")
            self.assertEqual(live_cfg.ES9_CA_BUNDLE_PATH, "")
            self.assertEqual(test_cfg.ES9_CA_BUNDLE_PATH, "")
            self.assertFalse((runtime_root / "Workspace" / "SCP11" / "ES9_TEST_CI_CA.pem").exists())
            self.assertFalse((runtime_root / "Workspace" / "SCP11" / "SK.DPauth.ECDSA.pem").exists())
            self.assertFalse((runtime_root / "Workspace" / "SCP11" / "live" / "ES9_TEST_CI_CA.pem").exists())
            self.assertFalse((runtime_root / "Workspace" / "SCP11" / "live" / "SK.DPauth.ECDSA.pem").exists())

    def test_eim_local_config_seeds_writable_runtime_tree_when_frozen(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            runtime_root = Path(temp_dir) / "runtime"
            patch_frozen, patch_executable, patch_env = self._frozen_patches(runtime_root)
            with patch_frozen, patch_executable, patch_env:
                cfg = EimLocalConfig()
            self.assertEqual(cfg.EIM_PACKAGES_DIR, str(runtime_root / "Workspace" / "LocalEIM" / "eim_packages"))
            self.assertTrue((runtime_root / "Workspace" / "LocalEIM" / "certs" / "eim").is_dir())
            self.assertTrue((runtime_root / "Workspace" / "LocalEIM" / "eim_identity.json").exists())
            self.assertTrue(
                (
                    runtime_root
                    / "Workspace"
                    / "LocalEIM"
                    / "eim_packages"
                    / "templates"
                    / "template_add_eim.json"
                ).exists()
            )
            addeim_readme = runtime_root / "Workspace" / "LocalEIM" / "certs" / "addeim" / "README.md"
            addeim_template = (
                runtime_root
                / "Workspace"
                / "LocalEIM"
                / "certs"
                / "addeim"
                / "eim_identity.template.json"
            )
            self.assertTrue(addeim_readme.exists())
            self.assertTrue(addeim_template.exists())
            addeim_template_text = addeim_template.read_text(encoding="utf-8")
            self.assertIn("/path/to/local_eim_signing_cert.pem", addeim_template_text)
            self.assertNotIn("Workspace/LocalEIM/certs/addeim/", addeim_template_text)
            self.assertIn('"eim_hostname_fqdn": "eim.example.test"', addeim_template_text)
            self.assertIn('"tls_connection_certificate_choice": "server_certificate"', addeim_template_text)
            self.assertIn('"https_over_tcp_retrieval": true', addeim_template_text)

    def test_eim_local_config_creates_required_dirs_without_seed_assets(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            required_directories = {
                "CERTS_DIR": root / "certs",
                "PROFILE_DIR": root / "profile",
                "METADATA_DIR": root / "profile" / "metadata",
                "DEBUG_DIR": root / "debug",
                "EIM_PACKAGES_DIR": root / "packages",
                "EIM_PACKAGE_TEMPLATES_DIR": root / "packages" / "templates",
                "EIM_HOTFOLDER_DIR": root / "packages" / "hotfolder",
                "EIM_POLL_FIXTURES_DIR": root / "packages" / "fixtures",
                "EIM_POLL_EIM_TO_ESIM_DIR": root / "packages" / "fixtures" / "eim_to_esim",
                "EIM_POLL_ESIM_TO_EIM_DIR": root / "packages" / "fixtures" / "esim_to_eim",
                "EIM_CERTS_DIR": root / "certs" / "eim",
            }
            with (
                mock.patch("SCP11.eim_local.config.ensure_seeded_workspace_tree"),
                mock.patch("SCP11.eim_local.config.ensure_seeded_workspace_file"),
            ):
                cfg = EimLocalConfig(
                    **{
                        field_name: str(directory)
                        for field_name, directory in required_directories.items()
                    }
                )

            for field_name, directory in required_directories.items():
                self.assertEqual(getattr(cfg, field_name), str(directory))
                self.assertTrue(directory.is_dir(), field_name)

    def test_local_access_session_resolves_repo_style_path_from_runtime_root_when_frozen(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            runtime_root = Path(temp_dir) / "runtime"
            target_file = runtime_root / "Workspace" / "LocalEIM" / "certs" / "eim" / "CERT.EIM.pem"
            target_file.parent.mkdir(parents=True, exist_ok=True)
            target_file.write_text("dummy\n", encoding="utf-8")
            patch_frozen, patch_executable, patch_env = self._frozen_patches(runtime_root)
            with patch_frozen, patch_executable, patch_env:
                cfg = LocalAccessConfig()
                session = LocalIsdrSession(cfg=cfg, apdu_channel=_DummyApduChannel())
                resolved = session._normalize_user_path(
                    "SCP11/eim_local/certs/eim/CERT.EIM.pem",
                    base_dir=cfg.CERTS_DIR,
                )
            self.assertEqual(resolved, str(target_file))

    def test_local_access_session_remaps_legacy_scp03_aid_path_to_workspace_when_frozen(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            runtime_root = Path(temp_dir) / "runtime"
            target_file = runtime_root / "Workspace" / "SCP03" / "aid.txt"
            target_file.parent.mkdir(parents=True, exist_ok=True)
            target_file.write_text("ISD-R: A0000005591010FFFFFFFF8900000100\n", encoding="utf-8")
            patch_frozen, patch_executable, patch_env = self._frozen_patches(runtime_root)
            with patch_frozen, patch_executable, patch_env:
                cfg = LocalAccessConfig()
                session = LocalIsdrSession(cfg=cfg, apdu_channel=_DummyApduChannel())
                resolved = session._normalize_user_path("SCP03/aid.txt")
            self.assertEqual(resolved, str(target_file))

    def test_es9_client_uses_runtime_root_for_lookup_cache_when_frozen(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            runtime_root = Path(temp_dir) / "runtime"
            patch_frozen, patch_executable, patch_env = self._frozen_patches(runtime_root)
            with patch_frozen, patch_executable, patch_env:
                client = Es9LikeClient(base_url="https://rsp.example.com")
            self.assertEqual(client._module_dir, str(runtime_root / "Workspace" / "SCP11" / "live"))
            self.assertEqual(client._legacy_module_dir, str(runtime_root / "SCP11" / "live"))
            self.assertEqual(client._workspace_root, str(runtime_root))
            self.assertEqual(
                client._es9_ca_lookup_path,
                str(runtime_root / "Workspace" / "SCP11" / "live" / "es9_ca_lookup.json"),
            )

    def test_device_inventory_defaults_follow_runtime_root_when_frozen(self) -> None:
        import yggdrasim_common.device_inventory as device_inventory
        import yggdrasim_common.inventory_crypto as inventory_crypto

        with tempfile.TemporaryDirectory() as temp_dir:
            runtime_root = Path(temp_dir) / "runtime"
            patch_frozen, patch_executable, patch_env = self._frozen_patches(runtime_root)
            with patch_frozen, patch_executable, patch_env:
                importlib.reload(inventory_crypto)
                importlib.reload(device_inventory)
                store = device_inventory.DeviceInventoryStore()
                self.assertEqual(
                    Path(store.db_path),
                    runtime_root / "state" / "device_inventory.sqlite3",
                )
                self.assertEqual(
                    Path(store.crypto.config_path),
                    runtime_root / "state" / "inventory_crypto.json",
                )
            importlib.reload(inventory_crypto)
            importlib.reload(device_inventory)


class InstalledRuntimePathTests(unittest.TestCase):
    def test_noneditable_wheel_uses_xdg_user_data_root(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            expected = Path(temp_dir) / "YggdraSIM"
            with (
                mock.patch.object(runtime_paths, "is_frozen", return_value=False),
                mock.patch.object(runtime_paths, "_editable_source_root", return_value=None),
                mock.patch.dict(
                    os.environ,
                    {
                        "XDG_DATA_HOME": temp_dir,
                        runtime_paths.RUNTIME_ROOT_ENV: "",
                    },
                    clear=False,
                ),
            ):
                resolved = runtime_paths.runtime_root()
            self.assertEqual(resolved, str(expected))
            self.assertTrue(expected.is_dir())

    def test_editable_checkout_keeps_repository_runtime_root(self) -> None:
        repo_root = Path(runtime_paths.__file__).resolve().parent.parent
        with (
            mock.patch.object(runtime_paths, "is_frozen", return_value=False),
            mock.patch.dict(
                os.environ,
                {runtime_paths.RUNTIME_ROOT_ENV: ""},
                clear=False,
            ),
        ):
            self.assertEqual(runtime_paths.runtime_root(), str(repo_root))


class WriteProbeTests(unittest.TestCase):
    def test_the_write_probe_writes_and_removes_its_file_without_an_fsync(self) -> None:
        # Every entry point probes its runtime root. An fsync there waited for the file system's journal:
        # 10-56 s under other processes' writes, once over 4 minutes, and the shells missed their deadlines.
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir) / "runtime"
            written: list[bytes] = []
            real_write = os.write

            def write(descriptor: int, data: bytes) -> int:
                written.append(bytes(data))
                return real_write(descriptor, data)

            with (
                mock.patch.object(runtime_paths.os, "fsync", side_effect=AssertionError("fsync in the probe")),
                mock.patch.object(runtime_paths.os, "write", side_effect=write),
                mock.patch.dict(os.environ, {runtime_paths.RUNTIME_ROOT_ENV: str(root)}, clear=False),
            ):
                self.assertEqual(runtime_paths.runtime_root(), str(root))
            self.assertEqual(written, [b"ok\n"])
            self.assertEqual(list(root.iterdir()), [])

    def test_an_unwritable_root_is_still_refused(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir) / "runtime"
            root.mkdir(mode=0o700)
            with mock.patch.object(runtime_paths.tempfile, "mkstemp", side_effect=PermissionError("read-only")):
                with self.assertRaises(OSError):
                    runtime_paths._ensure_writable_root(str(root))
                self.assertIsNone(runtime_paths._try_writable_root(str(root)))


if __name__ == "__main__":
    unittest.main()
