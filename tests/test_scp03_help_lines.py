# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""Every SCP03 shell verb has a line in HELP, apart from aliases of a verb that has one.

The verbs are the keys of ``CommandRegistry.build()`` (read from the source, so no
shell is built); an alias is exempt only while it runs the same handler as a verb
the help names.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COMMANDS = ROOT / "SCP03" / "interface" / "commands.py"
HELP = ROOT / "SCP03" / "interface" / "help_menu.py"

# Second names of INSTALL family verbs and LOAD; HELP lists the first name.
ALIASES = {
    "INSTALL-FILE",
    "INSTALL-INSTALL",
    "LOAD-CAP",
    "INSTALL-FOR-LOAD",
    "INSTALL-FOR-INSTALL",
    "INSTALL-SELECTABLE",
    "INSTALL-EXTRADITION",
    "INSTALL-REGISTRY",
    "INSTALL-PERSONALIZE",
}


def _verbs() -> dict[str, str]:
    """Verb -> the source text of its handler, from the dict literals in ``build``."""
    tree = ast.parse(COMMANDS.read_text(encoding="utf-8"))
    found: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "build":
            for item in ast.walk(node):
                if not isinstance(item, ast.Dict):
                    continue
                for key, value in zip(item.keys, item.values):
                    if isinstance(key, ast.Constant) and isinstance(key.value, str) and isinstance(value, ast.Tuple):
                        found[key.value] = ast.unparse(value.elts[0])
    return found


def _in_help(verb: str, text: str) -> bool:
    return re.search(r"(?<![A-Z0-9-])" + re.escape(verb) + r"(?![A-Z0-9-])", text) is not None


def test_every_verb_but_an_alias_has_a_help_line():
    verbs = _verbs()
    text = HELP.read_text(encoding="utf-8")
    assert len(verbs) > 80
    missing = sorted(verb for verb in verbs if verb not in ALIASES and not _in_help(verb, text))
    assert missing == []


def test_each_alias_runs_the_handler_of_a_verb_the_help_names():
    verbs = _verbs()
    text = HELP.read_text(encoding="utf-8")
    listed = {handler for verb, handler in verbs.items() if verb not in ALIASES and _in_help(verb, text)}
    for alias in sorted(ALIASES):
        assert alias in verbs, alias
        assert verbs[alias] in listed, alias
