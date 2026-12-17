# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""State checks of the simulated ISD-R's ES10c EnableProfile, DisableProfile and DeleteProfile.

SGP.22 v3.1 §5.7.16 (EnableProfile: "Verify that the Target Profile is in the Disabled state",
profileNotInDisabledState(2)), §5.7.17 (DisableProfile: "in the Enabled state",
profileNotInEnabledState(2)) and §5.7.18 (DeleteProfile: "not in Enabled state",
profileNotInDisabledState(2)). A refused command changes no state and raises no Notification.
"""

from __future__ import annotations

import unittest

from SIMCARD.etsi_fs import build_default_state
from SIMCARD.sgp import SgpLogic
from SIMCARD.utils import tlv


def _result(tag: str, value: int) -> bytes:
    return bytes.fromhex(tag) + bytes([3]) + bytes.fromhex("8001") + bytes([value])


class Es10cStateCheckTests(unittest.TestCase):
    def setUp(self) -> None:
        self.state = build_default_state()
        self.logic = SgpLogic(self.state)
        self.enabled = next(profile for profile in self.state.profiles if profile.state == "enabled")
        self.disabled = next(profile for profile in self.state.profiles if profile.state == "disabled")
        self.state.notifications = []

    def _send(self, tag: str, aid: str) -> bytes:
        if tag == "BF33":
            request = tlv(tag, tlv("4F", bytes.fromhex(aid)))
        else:
            request = tlv(tag, tlv("A0", tlv("4F", bytes.fromhex(aid))) + tlv("81", b"\x00"))
        response, sw1, sw2 = self.logic.handle_store_data(request)
        self.assertEqual((sw1, sw2), (0x90, 0x00))
        return response

    def _states(self) -> dict[str, str]:
        return {profile.aid: profile.state for profile in self.state.profiles}

    def test_disabling_a_disabled_profile_is_refused(self) -> None:
        before = self._states()
        self.assertEqual(self._send("BF32", self.disabled.aid), _result("BF32", 2))
        self.assertEqual(self._states(), before)
        self.assertEqual(self.state.notifications, [])

    def test_deleting_an_enabled_profile_is_refused(self) -> None:
        before = self._states()
        self.assertEqual(self._send("BF33", self.enabled.aid), _result("BF33", 2))
        self.assertEqual(self._states(), before)
        self.assertEqual(self.state.notifications, [])

    def test_enabling_an_enabled_profile_changes_nothing(self) -> None:
        before = self._states()
        self.assertEqual(self._send("BF31", self.enabled.aid), _result("BF31", 0))
        self.assertEqual(self._states(), before)
        self.assertEqual(self.state.notifications, [])

    def test_enabling_an_enabled_profile_is_refused_under_conformance_strict(self) -> None:
        self.state.conformance_strict = True
        self.assertEqual(self._send("BF31", self.enabled.aid), _result("BF31", 2))
        self.assertEqual(self.state.notifications, [])

    def test_the_allowed_transitions_still_answer_ok(self) -> None:
        self.assertEqual(self._send("BF32", self.enabled.aid), _result("BF32", 0))
        self.assertEqual(self._send("BF33", self.enabled.aid), _result("BF33", 0))
        self.assertEqual(self._send("BF31", self.disabled.aid), _result("BF31", 0))
        self.assertEqual(self._states()[self.disabled.aid], "enabled")

    def test_an_unknown_profile_answers_not_found(self) -> None:
        unknown = "A0000005591010FFFFFFFF8900009999"
        for tag in ("BF31", "BF32", "BF33"):
            self.assertEqual(self._send(tag, unknown), _result(tag, 1))


if __name__ == "__main__":
    unittest.main()
