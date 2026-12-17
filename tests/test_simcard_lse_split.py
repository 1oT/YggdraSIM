# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
"""Every field of SimCardState and every sub-module attribute is an LSE's or the platform's, never both.

ETSI TS 102 221 v18.4 §8.10: an LSE has its own file system, applications, security
status, CAT session and runtime. The engine swaps the LSE's part of its one state when
the selected LSI changes (SIMCARD/lse_base.py), so a field added later and placed in
neither list would leak between LSEs; this test makes the author place it.
"""
from __future__ import annotations

import dataclasses

import pytest

from SIMCARD.engine import SimulatedSimCardEngine
from SIMCARD.state import (
    LSE_FIELDS,
    LSE_MODULE_ATTRIBUTES,
    PLATFORM_FIELDS,
    PLATFORM_MODULE_ATTRIBUTES,
    SimCardState,
)

MODULES = ("fs", "naa", "auth", "identity", "scp03", "gp", "sgp", "scp80", "toolkit")


def test_every_state_field_is_placed_once() -> None:
    names = [item.name for item in dataclasses.fields(SimCardState)]
    lse = set(LSE_FIELDS)
    platform = set(PLATFORM_FIELDS)
    assert len(lse) == len(LSE_FIELDS), "a field is listed twice in LSE_FIELDS"
    assert len(platform) == len(PLATFORM_FIELDS), "a field is listed twice in PLATFORM_FIELDS"
    assert sorted(set(names) - lse - platform) == [], "fields in neither list"
    assert sorted(lse & platform) == [], "fields in both lists"
    assert sorted((lse | platform) - set(names)) == [], "listed names SimCardState does not have"


def test_the_lse_owns_what_clause_8_10_names() -> None:
    # File system, security status, CAT session and the Profile an eSIM Port holds.
    for name in ("nodes", "current_node_id", "chv_references", "toolkit", "active_profile_aid", "scp03_session"):
        assert name in LSE_FIELDS
    # One RSP session per eUICC (SGP.22 v3.1 §3.0.3) and the LSE base's own agreement.
    for name in ("sgp_session", "profiles", "lse_session", "mep", "reset_counter"):
        assert name in PLATFORM_FIELDS


@pytest.fixture(scope="module")
def engine(tmp_path_factory) -> SimulatedSimCardEngine:
    root = tmp_path_factory.mktemp("lse-split")
    return SimulatedSimCardEngine(euicc_store_root=str(root / "euicc"), private=True)


@pytest.mark.parametrize("module_name", MODULES)
def test_every_sub_module_attribute_is_placed_once(engine: SimulatedSimCardEngine, module_name: str) -> None:
    attributes = set(vars(getattr(engine, module_name)))
    lse = set(LSE_MODULE_ATTRIBUTES.get(module_name, ()))
    platform = set(PLATFORM_MODULE_ATTRIBUTES.get(module_name, ()))
    assert sorted(attributes - lse - platform) == [], f"{module_name}: attributes in neither list"
    assert sorted(lse & platform) == [], f"{module_name}: attributes in both lists"
    assert sorted((lse | platform) - attributes) == [], f"{module_name}: listed attributes it does not have"


def test_every_module_with_lse_attributes_is_an_engine_module() -> None:
    assert set(LSE_MODULE_ATTRIBUTES) <= set(MODULES)
    assert set(PLATFORM_MODULE_ATTRIBUTES) <= set(MODULES)
