# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
"""SCP80 package entry point."""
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

import argparse
import sys
import os

from yggdrasim_common.process_debug import add_debug_argument, set_global_debug
from yggdrasim_common.quit_control import QuitAllRequested


def run_standalone():
    """Parse CLI arguments and start the SCP80 interactive OTA shell."""
    if __package__:
        from .cli import OtaShell
    else:
        # Bare-script launch (``python SCP80/main.py``). The repo root
        # goes on the path, never this directory: ``SCP80/main.py`` at
        # the front of ``sys.path`` shadows the top-level ``main``
        # package that every console entry point resolves through.
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        if repo_root not in sys.path:
            sys.path.insert(0, repo_root)
        from SCP80.cli import OtaShell
    parser = argparse.ArgumentParser(description="YggdraSIM SCP80 OTA Shell")
    parser.add_argument(
        "--cmd",
        type=str,
        help="Semicolon-separated commands for non-interactive execution",
    )
    parser.add_argument(
        "--stdin",
        action="store_true",
        help="Read newline-separated commands from stdin for non-interactive execution",
    )
    readers = parser.add_mutually_exclusive_group()
    readers.add_argument(
        "--reader",
        type=str,
        default="",
        help=(
            "Reader by name: a PC/SC reader or a Remote Lab reader (as 'set reader_name'). "
            "Without --reader or --reader-index the reader transport opens no reader."
        ),
    )
    readers.add_argument(
        "--reader-index",
        type=int,
        default=None,
        help=(
            "Reader by PC/SC index for this run (as 'set reader_idx'); an index names another "
            "reader once a reader driver is loaded or removed, so prefer --reader."
        ),
    )
    add_debug_argument(
        parser,
        help_text="Enable verbose debug output for this SCP80 session.",
    )
    from yggdrasim_common.esim_port_args import FAMILY_PROFILE, add_esim_port_arguments, shell_startup

    add_esim_port_arguments(parser, family=FAMILY_PROFILE)
    args = parser.parse_args()
    set_global_debug(bool(getattr(args, "debug", False)))
    shell_startup(
        args,
        parser,
        family=FAMILY_PROFILE,
        reader_name=str(args.reader or ""),
        reader_index=int(args.reader_index or 0),
    )
    shell = OtaShell()
    if str(args.reader or "").strip():
        shell.config.set("reader_name", args.reader)
    if args.reader_index is not None:
        if args.reader_index < 0:
            parser.error("--reader-index: a PC/SC index is 0 or more.")
        shell.config.set("reader_idx", str(args.reader_index))
    # A batch in which a command failed ends with exit code 1.
    if args.cmd:
        if not shell.run_commands(args.cmd):
            sys.exit(1)
        return
    if args.stdin:
        command_lines = []
        for raw_line in sys.stdin.read().splitlines():
            command_text = str(raw_line or "").strip()
            if len(command_text) == 0:
                continue
            if command_text.startswith("#"):
                continue
            command_lines.append(command_text)
        if not shell.run_commands("; ".join(command_lines)):
            sys.exit(1)
        return
    shell.run()


if __name__ == "__main__":
    try:
        run_standalone()
    except QuitAllRequested:
        raise SystemExit(0)
