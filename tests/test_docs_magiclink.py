# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""pymdownx.magiclink in the docs configs makes no repository links out of plain text.

With `repo_url_shorthand` on, magiclink reads "#201" as an issue of the
configured repository and "PKCS#7" as issue 7 of a repository named PKCS. The
sources carry such text (CHANGELOG.md: pull requests offered to
eerimoq/asn1tools as #201, #209 and #210, "issue #10", "PKCS#7";
guides/CONFIGURATION_AND_CERTIFICATES.md: "PKCS#11"), and none of it names an
issue of YggdraSIM. Each config's own magiclink settings render the lines here.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

# markdown and pymdownx come with the docs environment (requirements-docs.txt), not with the test extras: the
# pytest-suite job skips this file, and the docs-strict job runs it.
markdown = pytest.importorskip("markdown")
pytest.importorskip("pymdownx")

ROOT = Path(__file__).resolve().parents[1]
CONFIGS = ("mkdocs.yml", "mkdocs.oneot.yml")
PLAIN_TEXT = (
    "eerimoq/asn1tools as #201, #209 and #210.",
    "issue #10, seen on macOS",
    "a Bleichenbacher oracle in PKCS#7 EnvelopedData",
    "(PKCS#11, KMS); requesting any other value raises.",
)


class _ConfigLoader(yaml.SafeLoader):
    """Reads an mkdocs config; its `!!python/name:` values are not needed here."""


_ConfigLoader.add_multi_constructor("tag:yaml.org,2002:python/", lambda _loader, _suffix, _node: None)


def _magiclink_settings(name: str) -> dict:
    config = yaml.load((ROOT / name).read_text(encoding="utf-8"), Loader=_ConfigLoader)
    for entry in config["markdown_extensions"]:
        if isinstance(entry, dict) and "pymdownx.magiclink" in entry:
            return dict(entry["pymdownx.magiclink"] or {})
    raise AssertionError(f"{name} has no pymdownx.magiclink entry")


def _render(settings: dict, text: str) -> str:
    return markdown.Markdown(extensions=["pymdownx.magiclink"],
                             extension_configs={"pymdownx.magiclink": settings}).convert(text)


@pytest.mark.parametrize("name", CONFIGS)
@pytest.mark.parametrize("text", PLAIN_TEXT)
def test_plain_text_stays_text(name: str, text: str) -> None:
    assert "<a " not in _render(_magiclink_settings(name), text)


@pytest.mark.parametrize("name", CONFIGS)
def test_a_written_out_address_still_links(name: str) -> None:
    html = _render(_magiclink_settings(name), "See https://github.com/1oT/YggdraSIM/issues for reports.")
    assert 'href="https://github.com/1oT/YggdraSIM/issues"' in html
