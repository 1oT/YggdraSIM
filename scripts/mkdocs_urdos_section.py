# SPDX-License-Identifier: GPL-3.0-or-later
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
"""mkdocs hook: the UrdOS section of YggdraSIM's site.

UrdOS's repository is a git submodule at external/urdos. Its site-docs/ is
reached through the symbolic link site-docs/urdos, so UrdOS's pages build
under /urdos/ with this site's theme. The hook does three things:

- it reads UrdOS's own mkdocs.yml and puts its nav, each path under urdos/,
  at the head of this site's nav entry "UrdOS", so a page UrdOS adds reaches
  this nav when the submodule moves, with no change here;
- it renders UrdOS's pages with UrdOS's own markdown_extensions, so they read
  as they do in UrdOS's own build: this site's extensions would add its
  abbreviations to every page, turn "PKCS #15" into a link to an issue of
  this repository, and "decision 115 (c)" into a copyright sign;
- it takes the edit and view buttons off UrdOS's pages, whose source is in
  UrdOS's repository and not in this one.

A checkout without the submodule fails the build with the command that
fetches it.
"""

from __future__ import annotations

from pathlib import Path

from mkdocs.config import load_config
from mkdocs.exceptions import PluginError

SUBMODULE = "external/urdos"
MOUNT = "urdos"
TAB = "UrdOS"

_markdown = {}


class _UrdosMarkdown:
    """This site's configuration, with UrdOS's markdown_extensions and mdx_configs."""

    def __init__(self, base, markdown):
        self._base = base
        self._markdown = markdown

    def __getitem__(self, key):
        return self._markdown[key] if key in self._markdown else self._base[key]

    def __getattr__(self, key):
        return self._markdown[key] if key in self._markdown else getattr(self._base, key)


def _under_mount(item):
    if isinstance(item, str):
        return item if "://" in item else f"{MOUNT}/{item}"
    if isinstance(item, list):
        return [_under_mount(entry) for entry in item]
    if isinstance(item, dict):
        return {title: _under_mount(value) for title, value in item.items()}
    raise PluginError(f"UrdOS section: unexpected entry in UrdOS's nav: {item!r}")


def on_config(config):
    root = Path(config.config_file_path).resolve().parent
    submodule = root / SUBMODULE
    urdos_file = submodule / "mkdocs.yml"
    if not urdos_file.is_file():
        raise PluginError(
            f"UrdOS section: {SUBMODULE} is empty; fetch it with: "
            f"git submodule update --init {SUBMODULE}"
        )
    mount = Path(config.docs_dir) / MOUNT
    if mount.resolve() != (submodule / "site-docs").resolve():
        raise PluginError(f"UrdOS section: {mount} is not the link to {SUBMODULE}/site-docs")
    urdos = load_config(str(urdos_file))
    if not urdos.nav:
        raise PluginError(f"UrdOS section: {urdos_file} has no nav")
    tabs = [entry for entry in (config.nav or []) if isinstance(entry, dict) and TAB in entry]
    if len(tabs) != 1:
        raise PluginError(f"UrdOS section: the nav needs exactly one entry {TAB!r}, found {len(tabs)}")
    tabs[0][TAB] = _under_mount(urdos.nav) + list(tabs[0][TAB] or [])
    _markdown.clear()
    _markdown.update(markdown_extensions=urdos.markdown_extensions, mdx_configs=urdos.mdx_configs)
    return config


def on_pre_page(page, config, files):
    if page.file.src_uri.startswith(f"{MOUNT}/"):
        render = page.render
        page.render = lambda config, files: render(_UrdosMarkdown(config, dict(_markdown)), files)
    return page


def on_page_context(context, page, config, nav):
    if page.file.src_uri.startswith(f"{MOUNT}/"):
        page.edit_url = None
    return context
