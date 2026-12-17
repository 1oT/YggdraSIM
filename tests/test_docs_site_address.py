# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""The docs site's own address: `site_url` of both site configs is where the site is served.

mkdocs writes `site_url` into every page's canonical link and every `<loc>` of
sitemap.xml, and builds the 404 page with absolute paths under its path. Both
configs carry one value; the 1oT variant (mkdocs.oneot.yml) is the build served
there.
"""

from __future__ import annotations

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
SITE = "https://yggdrasim.1ot.com/"


class _ConfigLoader(yaml.SafeLoader):
    """Reads an mkdocs config; its `!!python/name:` values are not needed here."""


_ConfigLoader.add_multi_constructor("tag:yaml.org,2002:python/", lambda _loader, _suffix, _node: None)


def _config(name: str) -> dict:
    return yaml.load((ROOT / name).read_text(encoding="utf-8"), Loader=_ConfigLoader)


def test_site_url_is_the_address_the_site_is_served_at() -> None:
    assert _config("mkdocs.yml")["site_url"] == SITE


def test_the_1ot_variant_is_served_at_the_same_address() -> None:
    assert _config("mkdocs.oneot.yml")["site_url"] == SITE
