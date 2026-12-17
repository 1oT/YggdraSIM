# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
#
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

"""Tests that give a SAIP bridge an input file save its configuration under a temporary directory.

``SaipToolBridge.set_input_file`` saves the bridge's configuration
(``Workspace/SAIP/saip_tool_config.json`` of its workspace root by default).
A test that roots a bridge at the checkout to reach the bundled reference
profile wrote the checkout's own file, so a run left the workspace changed.
Each test named here is run with ``_save_config`` recorded (and nothing
written); no configuration it saves may sit in the checkout's Workspace (a
temporary directory the test removes is fine, wherever it is).
"""

from __future__ import annotations

import unittest
from pathlib import Path
from unittest import mock

import pytest

from Tools.ProfilePackage.saip_tool import SaipToolBridge

REPO_WORKSPACE = Path(__file__).resolve().parents[1] / "Workspace"


def _saved_configs(test_name: str) -> list[Path]:
    saved: list[Path] = []

    def record(bridge: SaipToolBridge) -> None:
        saved.append(Path(bridge.config_path).resolve())

    with mock.patch.object(SaipToolBridge, "_save_config", record):
        suite = unittest.defaultTestLoader.loadTestsFromName(test_name)
        result = unittest.TestResult()
        suite.run(result)
    assert result.testsRun == 1, test_name
    assert not result.errors and not result.failures, result.errors + result.failures
    return saved


def _in_checkout(paths: list[Path]) -> list[Path]:
    return [path for path in paths if path.is_relative_to(REPO_WORKSPACE.resolve())]


def test_the_inspect_test_saves_no_configuration_in_the_checkout() -> None:
    saved = _saved_configs(
        "test_profile_package_shell.ProfilePackageShellTests."
        "test_cmd_inspect_reports_invalid_profile_asn1_with_context"
    )
    assert saved, "the test no longer sets an input file; pick another one here"
    assert _in_checkout(saved) == []


@pytest.mark.slow
@pytest.mark.parametrize("name", [
    "test_adf_bootstrap_defaults_remember_last_values_per_root_kind",
    "test_invalid_profile_raises_clean_asn1_error",
])
def test_the_transcode_tui_tests_save_no_configuration_in_the_checkout(name: str) -> None:
    saved = _saved_configs(f"test_saip_transcode_tui.SaipTranscodeTuiInteractionTests.{name}")
    assert saved
    assert _in_checkout(saved) == []
