# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""``/api/backend/*`` -- thin wrapper over ``yggdrasim_common.card_backend``.

The GUI's top-bar card-backend switch routes through these endpoints.
Setting the backend here is scoped to the server process
(``persist=False``) so a GUI toggle cannot silently rewrite the
operator's on-disk selection; the existing CLI menu remains the surface
for persistent changes.
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel


router = APIRouter(prefix="/api/backend", tags=["card-backend"])


class BackendOption(BaseModel):
    name: str
    label: str
    plugin: bool
    virtual: bool
    reader_name: str


class BackendState(BaseModel):
    backend: str
    source: str
    is_simulated: bool
    # The simulator or a plugin's card backend: one card, no PC/SC reader.
    is_virtual: bool = False
    description: str = ""
    # Every backend the switch offers; plugin backends follow the two built-in ones.
    available: list[BackendOption] = []


class SetBackendRequest(BaseModel):
    backend: str


@router.get("/state", response_model=BackendState)
def get_state() -> BackendState:
    """Return the current card-backend configuration as a JSON object."""
    return _state()


def _state() -> BackendState:
    from yggdrasim_common import card_backend as cb

    return BackendState(
        backend=cb.get_card_backend(),
        source=cb.get_card_backend_source(),
        is_simulated=cb.is_simulated_card_backend(),
        is_virtual=cb.is_virtual_card_backend(),
        description=cb.describe_card_backend(),
        available=[BackendOption(**row) for row in cb.available_card_backends()],
    )


@router.post("/card", response_model=BackendState)
def set_backend(body: SetBackendRequest) -> BackendState:
    """Update the active card-backend choice and return the new state."""
    from yggdrasim_common import card_backend as cb

    if not cb.is_known_card_backend(body.backend):
        known = ", ".join(repr(row["name"]) for row in cb.available_card_backends())
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported backend {body.backend!r}; expected one of {known}.",
        )
    normalized = cb.normalize_card_backend(body.backend)
    # Session-scoped change: the GUI never rewrites the persisted file.
    cb.set_card_backend(normalized, persist=False)
    return _state()
