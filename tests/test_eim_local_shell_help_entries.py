# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""Every verb of the eIM-local shell has a HELP entry.

``HELP <verb>`` without an entry prints a ``[-]`` line, which fails a ``--cmd`` batch
(yggdrasim_common.batch_outcome); the three hotfolder report verbs had none.
"""

from __future__ import annotations

import ast
from pathlib import Path

_SOURCE = Path(__file__).resolve().parents[1] / "SCP11" / "eim_local" / "main.py"


def _dict_keys(attribute: str) -> set[str]:
    for node in ast.walk(ast.parse(_SOURCE.read_text(encoding="utf-8"))):
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            target = node.targets[0] if isinstance(node, ast.Assign) else node.target
            if isinstance(target, ast.Attribute) and target.attr == attribute and isinstance(node.value, ast.Dict):
                return {key.value for key in node.value.keys if isinstance(key, ast.Constant)}
    raise AssertionError(f"{attribute} not found")


def test_every_verb_has_a_help_entry() -> None:
    commands = _dict_keys("_commands")
    docs = _dict_keys("_command_docs")
    assert {"HOTFOLDER-METADATA", "HOTFOLDER-EXPORT", "HOTFOLDER-AGGREGATE"} <= commands
    assert commands - docs == set()
