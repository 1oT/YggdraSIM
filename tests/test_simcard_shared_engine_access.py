# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""In-process tools reach the shared simulated card through the facade's lock.

The MCP simulator tools, CardClone and ApduFuzz send without a connection facade;
``transmit_shared`` and ``shared_engine_locked`` give them the same lock and the same
refusal while a validation session holds the card, and no reset.
"""

from __future__ import annotations

import unittest

from SIMCARD.connection import (
    SimulatedCardConnection,
    get_shared_engine,
    shared_engine_locked,
    transmit_shared,
)


class SharedEngineAccessTests(unittest.TestCase):
    def test_a_send_does_not_reset_the_card(self) -> None:
        before = get_shared_engine().state.reset_counter
        _data, sw1, _sw2 = transmit_shared(bytes.fromhex("00A40004023F00"))
        self.assertIn(sw1, (0x90, 0x91, 0x61))
        self.assertEqual(get_shared_engine().state.reset_counter, before)

    def test_a_validation_session_refuses_the_tools(self) -> None:
        holder = SimulatedCardConnection()
        holder.acquireValidationLease()
        try:
            with self.assertRaises(RuntimeError):
                transmit_shared(bytes.fromhex("00A40004023F00"))
            with self.assertRaises(RuntimeError):
                with shared_engine_locked():
                    pass
        finally:
            holder.releaseValidationLease()
        transmit_shared(bytes.fromhex("00A40004023F00"))

    def test_the_mcp_tools_that_send_use_it(self) -> None:
        import ast
        from pathlib import Path

        source = (Path(__file__).resolve().parents[1] / "Tools" / "YggdraMCP" / "server.py").read_text(encoding="utf-8")
        bodies = {
            node.name: ast.get_source_segment(source, node)
            for node in ast.walk(ast.parse(source))
            if isinstance(node, ast.FunctionDef)
        }
        for name in ("sim_filesystem_select", "sim_execute_psmo"):
            self.assertNotIn("get_shared_engine", bodies[name], name)
            self.assertRegex(bodies[name], r"transmit_shared|shared_engine_locked", name)


if __name__ == "__main__":
    unittest.main()
