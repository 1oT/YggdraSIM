# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""Action registry and spec dataclasses.

This module defines three building blocks:

* :class:`ActionField` -- one form field on an action (name, kind, required,
  default, help, enum choices, placeholder).
* :class:`ActionSpec`  -- everything the UI needs to render a card and
  everything the API needs to dispatch the call.
* :class:`ActionRegistry` -- singleton-like container with idempotent
  :meth:`register` so subsystem modules can self-register safely.

The registry is intentionally small. Bundled modules register on import and
plugins contribute through ``extend_target_with_plugins`` once the bundled
set is in. Dispatchers use lazy imports so nothing from SCP03 / SCP11 /
eim_local is loaded until the action actually fires.

Both dataclasses check the fields the catalogue serialises as text at
construction, so a malformed spec is refused where it is built (a plugin's
``extend_target``, recorded as that plugin's load error) instead of turning
``GET /api/actions`` into an HTTP 500 for every action.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Optional


def _require_text(owner: str, name: str, value: Any) -> None:
    """Refuse a non-``str`` value for a field the catalogue serialises as text.

    The usual slip is a trailing comma inside a parenthesised run of adjacent
    string literals, which makes the field a one-element tuple.
    """
    if isinstance(value, str):
        return
    hint = ""
    if isinstance(value, tuple) and all(isinstance(item, str) for item in value):
        hint = " (adjacent string literals with a trailing comma form a tuple)"
    raise TypeError(f"{owner}: {name} must be a str, got {type(value).__name__}{hint}")


FieldKind = str
# Known values used by the UI renderer:
#   "string"     : plain text input
#   "hex"        : hex input, coerced to uppercase + space-stripped
#   "int"        : numeric input, with optional min/max
#   "bool"       : checkbox
#   "enum"       : <select> backed by ``choices``
#   "text"       : multi-line <textarea>
#   "reader"     : PC/SC reader picker (populated from /api/live/readers)
#   "path"       : filesystem file picker (open-file dialog)
#   "directory"  : filesystem directory picker (open-folder dialog)
#   "save_path"  : filesystem save-as picker (save-file dialog)
#   "json"       : multi-line <textarea>; the text reaches the dispatcher
#                  unchanged and the dispatcher parses it
#   "float"      : plain input; the value reaches the dispatcher unchanged
#   "esim_port"  : the eSIM Port the action runs on (a number 0-31, or
#                  "isdr"), filled by the page from the active port tab
#                  beside "reader"; ``coerce_input`` gives an int, "isdr"
#                  or None (yggdrasim_common.esim_ports.parse_esim_port)
#
# All of "path", "directory", "save_path" are stored as plain strings by
# the backend; ``coerce_input`` treats them as ``string``. The distinction
# exists purely so the frontend can wire a native file-picker.
KNOWN_FIELD_KINDS = frozenset({
    "string", "hex", "int", "bool", "enum", "text", "reader",
    "path", "directory", "save_path", "json", "float", "esim_port",
})


# The scope of a card action on a card with eSIM Ports (SGP.22 v3.1 clause
# 2.12): "isdr" runs on the ISD-R, whichever port the ISD-R view sends on;
# "port" runs on one port's own file system and applications. An action says
# so by tag; one without the tag takes its subsystem's default.
SCOPE_ISDR = "isdr"
SCOPE_PORT = "port"
SCOPE_TAG_PREFIX = "scope:"
SCOPE_TAG_ISDR = SCOPE_TAG_PREFIX + SCOPE_ISDR
SCOPE_TAG_PORT = SCOPE_TAG_PREFIX + SCOPE_PORT
DEFAULT_SCOPE_BY_SUBSYSTEM: dict[str, str] = {
    "eSIM Management": SCOPE_ISDR,
    "Local eIM": SCOPE_ISDR,
    "SCP11 Local": SCOPE_ISDR,
    "SCP03": SCOPE_PORT,
    "SCP80": SCOPE_PORT,
    "Local OTA": SCOPE_PORT,
    "SIMCARD": SCOPE_PORT,
}


@dataclass(frozen=True)
class ActionField:
    """One input field on an action form."""

    name: str
    label: str
    kind: FieldKind = "string"
    required: bool = False
    default: Optional[Any] = None
    help: str = ""
    placeholder: str = ""
    choices: Optional[list[str]] = None
    secret: bool = False
    multiline: bool = False
    # Minimum / maximum for numeric inputs; ignored otherwise.
    min_value: Optional[int] = None
    max_value: Optional[int] = None

    def __post_init__(self) -> None:
        owner = f"ActionField {self.name!r}"
        for name in ("name", "label", "kind", "help", "placeholder"):
            _require_text(owner, name, getattr(self, name))

    def to_schema(self) -> dict[str, Any]:
        """Return a JSON-serialisable schema dict describing this action parameter."""
        data: dict[str, Any] = {
            "name": self.name,
            "label": self.label,
            "kind": self.kind,
            "required": self.required,
            "help": self.help,
            "placeholder": self.placeholder,
            "secret": self.secret,
            "multiline": self.multiline,
        }
        if self.default is not None:
            data["default"] = self.default
        if self.choices is not None:
            data["choices"] = list(self.choices)
        if self.min_value is not None:
            data["min_value"] = self.min_value
        if self.max_value is not None:
            data["max_value"] = self.max_value
        return data


OutputKind = str
# Known values, used by the UI renderer:
#   "json"       : pretty-printed JSON card
#   "table"      : header + rows (list of dicts)
#   "tree"       : recursive nested-list tree
#   "fcp"        : FCP + payload view (for SCP03 file reads)
#   "hex"        : raw hex dump
#   "log_stream" : WebSocket streamed {level, message, ...} events
#   "markdown"   : multiline text rendered as <pre>


Dispatcher = Callable[..., Any]
"""Dispatchers return a plain dict for ``run``, or an async generator of
events for ``stream``. The registry does not enforce signature -- the
routes adapter validates at dispatch time.
"""


@dataclass
class ActionContext:
    """Handle passed to dispatchers.

    Provides access to the active card session manager, the event-loop
    (for background-thread → asyncio bridging in streaming actions), and
    a structured cancel flag. Dispatchers should not reach into FastAPI
    internals -- anything they need lives on this context.
    """

    session_id: Optional[str] = None
    extras: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ActionSpec:
    """Declarative description of a single Command Center action."""

    id: str
    subsystem: str
    title: str
    description: str
    inputs: tuple[ActionField, ...] = ()
    output_kind: OutputKind = "json"
    dispatcher: Optional[Dispatcher] = None
    requires_card: bool = False
    # ``requires_auth`` signals that the dispatcher will reject calls
    # made without a live, authenticated GlobalPlatform secure session
    # (typically because the card returns 69 82 / 69 85 -- "security
    # status not satisfied" -- for any command that crosses the SCP
    # secure-messaging envelope). The GUI uses this flag to gate the
    # Run button behind an authentication prompt so operators don't
    # submit an ``scp03.install_*`` / ``scp03.put_key`` form only to
    # have it bounce on the first APDU. Backend dispatchers still
    # enforce the invariant themselves (``_require_auth_session``) --
    # the flag is a UX hint, never a security boundary.
    requires_auth: bool = False
    streams: bool = False
    tags: tuple[str, ...] = ()
    # For an action whose form has a reader field it does not always use
    # (an EID given by hand makes the card unnecessary): called with the
    # coerced inputs, False means this call drives no card. The route then
    # claims no reader for it, so it is not refused while something else,
    # a listener for one, holds that reader. None means every call uses the
    # reader its field names. It has to say what the dispatcher does: a call
    # that reaches a card without the claim is not kept apart from the others.
    uses_reader: Optional[Callable[[dict[str, Any]], bool]] = None

    def __post_init__(self) -> None:
        owner = f"ActionSpec {self.id!r}"
        for name in ("id", "subsystem", "title", "description", "output_kind"):
            _require_text(owner, name, getattr(self, name))
        if isinstance(self.inputs, (tuple, list)) is False:
            raise TypeError(f"{owner}: inputs must be a tuple of ActionField, got {type(self.inputs).__name__}")
        for index, entry in enumerate(self.inputs):
            if isinstance(entry, ActionField) is False:
                raise TypeError(f"{owner}: inputs[{index}] must be an ActionField, got {type(entry).__name__}")
        if isinstance(self.tags, (tuple, list)) is False:
            raise TypeError(f"{owner}: tags must be a tuple of str, got {type(self.tags).__name__}")
        for index, tag in enumerate(self.tags):
            _require_text(owner, f"tags[{index}]", tag)

    def to_schema(self) -> dict[str, Any]:
        """Return a JSON-serialisable schema dict describing this action."""
        return {
            "id": self.id,
            "subsystem": self.subsystem,
            "title": self.title,
            "description": self.description,
            "output_kind": self.output_kind,
            "inputs": [field.to_schema() for field in self.inputs],
            "requires_card": self.requires_card,
            "requires_auth": self.requires_auth,
            "streams": self.streams,
            "tags": list(self.tags),
            "scope": action_scope(self),
        }


def is_card_action(spec: "ActionSpec") -> bool:
    """True for an action that drives a card: it says so, or it names a reader or a port."""
    if bool(getattr(spec, "requires_card", False)):
        return True
    return any(getattr(entry, "kind", "") in ("reader", "esim_port") for entry in getattr(spec, "inputs", ()))


def action_scope(spec: "ActionSpec") -> str:
    """"isdr" or "port" for a card action (its tag, else its subsystem's default); "" otherwise."""
    for tag in getattr(spec, "tags", ()):
        if tag in (SCOPE_TAG_ISDR, SCOPE_TAG_PORT):
            return tag[len(SCOPE_TAG_PREFIX):]
    if is_card_action(spec) is False:
        return ""
    return DEFAULT_SCOPE_BY_SUBSYSTEM.get(str(getattr(spec, "subsystem", "")), "")


class ActionRegistry:
    """In-memory registry. Eager registration, idempotent by id."""

    def __init__(self) -> None:
        self._specs: dict[str, ActionSpec] = {}

    def register(self, spec: ActionSpec) -> ActionSpec:
        """Register *fn* as the handler for *action_id*."""
        existing = self._specs.get(spec.id)
        if existing is spec:
            return spec
        if existing is not None and _equivalent_action_spec(existing, spec):
            return existing
        if existing is not None:
            # Same id from a different ActionSpec → developer error. We
            # raise rather than silently overwrite so the tests catch it.
            raise ValueError(f"action id already registered: {spec.id!r}")
        self._specs[spec.id] = spec
        return spec

    def get(self, action_id: str) -> ActionSpec:
        if action_id not in self._specs:
            raise KeyError(f"unknown action: {action_id!r}")
        return self._specs[action_id]

    def has(self, action_id: str) -> bool:
        return action_id in self._specs

    def all(self) -> list[ActionSpec]:
        return sorted(self._specs.values(), key=lambda spec: (spec.subsystem, spec.title))

    def by_subsystem(self) -> dict[str, list[ActionSpec]]:
        """Return all registered actions grouped by subsystem name."""
        groups: dict[str, list[ActionSpec]] = {}
        for spec in self.all():
            groups.setdefault(spec.subsystem, []).append(spec)
        for values in groups.values():
            values.sort(key=lambda entry: entry.title)
        return groups

    def clear(self) -> None:
        """Only used in tests."""
        self._specs.clear()
        # ``PluginManager.extend_target`` records applied capability names on
        # the target.  A test reset must clear that stamp as well, otherwise a
        # freshly loaded provider cannot contribute its actions again.
        self.__dict__.pop("_yggdrasim_applied_plugin_capabilities", None)


_REGISTRY = ActionRegistry()


def _dispatcher_identity(dispatcher: Optional[Dispatcher]) -> tuple[str, str] | None:
    if dispatcher is None:
        return None
    return (
        str(getattr(dispatcher, "__module__", "")),
        str(getattr(dispatcher, "__qualname__", repr(dispatcher))),
    )


def _equivalent_action_spec(left: ActionSpec, right: ActionSpec) -> bool:
    """Return whether two specs expose the same action contract.

    During GUI startup a failed or interrupted module import can leave a
    few already-created specs in the process-wide registry. If the module is
    imported again, Python creates fresh dataclass and dispatcher objects even
    though the public action contract is unchanged. Treat that as idempotent,
    while still rejecting genuinely conflicting duplicate IDs.
    """
    if left.to_schema() != right.to_schema():
        return False
    if tuple(left.inputs) != tuple(right.inputs):
        return False
    return _dispatcher_identity(left.dispatcher) == _dispatcher_identity(right.dispatcher)


def get_registry() -> ActionRegistry:
    """Return the process-wide registry singleton."""
    return _REGISTRY


def ensure_builtin_actions_loaded() -> ActionRegistry:
    """Import all bundled action modules so they register themselves.

    Called lazily by the HTTP/WS routes on first access. Each submodule
    is wrapped in a try/except so a broken optional backend (e.g. missing
    ``pyscard``) doesn't hide the whole catalogue.
    """
    import importlib
    import logging

    log = logging.getLogger("yggdrasim.gui.actions")
    modules = (
        "yggdrasim_common.gui_server.actions.tools",
        "yggdrasim_common.gui_server.actions.eim_builder",
        "yggdrasim_common.gui_server.actions.scp03",
        "yggdrasim_common.gui_server.actions.scp11",
        "yggdrasim_common.gui_server.actions.scp11_live",
        "yggdrasim_common.gui_server.actions.scp11_local",
        "yggdrasim_common.gui_server.actions.eim_local",
        "yggdrasim_common.gui_server.actions.eim_local_ops",
        "yggdrasim_common.gui_server.actions.hil",
        "yggdrasim_common.gui_server.actions.card_bridge",
        "yggdrasim_common.gui_server.actions.saip",
        "yggdrasim_common.gui_server.actions.simcard",
        "yggdrasim_common.gui_server.actions.suci",
        "yggdrasim_common.gui_server.actions.scp80",
        "yggdrasim_common.gui_server.actions.ota_local",
        "yggdrasim_common.gui_server.actions.akma",
        "yggdrasim_common.gui_server.actions.yggdracore",
    )
    for module_name in modules:
        try:
            importlib.import_module(module_name)
        except Exception as load_error:  # noqa: BLE001 -- surface every failure mode
            log.warning(
                "action module failed to load: %s (%s: %s)",
                module_name,
                type(load_error).__name__,
                load_error,
            )
    # Plugins are executable operator-supplied code and are already protected
    # by the default-deny runtime gate.  Extend only after every built-in action
    # has registered so normal ActionRegistry collision handling remains the
    # single authority.  A broken optional provider must not hide the bundled
    # catalogue.
    try:
        from yggdrasim_common.plugin_runtime import extend_target_with_plugins

        extend_target_with_plugins(_REGISTRY)
    except Exception as load_error:  # noqa: BLE001 - isolate optional plugins
        log.warning(
            "plugin action contribution failed (%s: %s)",
            type(load_error).__name__,
            load_error,
        )
    return _REGISTRY


def coerce_input(field_spec: ActionField, raw: Any) -> Any:
    """Normalize a single form value according to its declared ``kind``.

    The HTTP router uses this before calling the dispatcher so every
    dispatcher receives typed kwargs. Missing-but-required fields raise
    ``ValueError`` with a field-scoped message.
    """
    if raw is None or (isinstance(raw, str) and len(raw.strip()) == 0):
        if field_spec.required:
            raise ValueError(f"{field_spec.name}: required field is empty")
        if field_spec.default is not None:
            return field_spec.default
        return None

    kind = field_spec.kind
    if kind in ("string", "text", "reader", "path", "directory", "save_path"):
        return str(raw)
    if kind == "esim_port":
        from yggdrasim_common.esim_ports import parse_esim_port

        try:
            return parse_esim_port(raw)
        except ValueError as err:
            raise ValueError(f"{field_spec.name}: {err}") from err
    if kind == "hex":
        # Accept the formats operators commonly paste from traces and
        # datasheets: grouped spaces/newlines, colon/dash/underscore
        # separators, and one leading ``0x`` prefix. Backend SCP03 hex
        # helpers use the same normalisation contract.
        cleaned = "".join(str(raw).split())
        cleaned = cleaned.replace(":", "").replace("-", "").replace("_", "")
        if cleaned.lower().startswith("0x"):
            cleaned = cleaned[2:]
        cleaned = cleaned.upper()
        if len(cleaned) == 0:
            if field_spec.required:
                raise ValueError(f"{field_spec.name}: hex string is empty")
            return ""
        if len(cleaned) % 2 != 0:
            raise ValueError(f"{field_spec.name}: hex string has odd length")
        for char in cleaned:
            if char not in "0123456789ABCDEF":
                raise ValueError(f"{field_spec.name}: non-hex character {char!r}")
        return cleaned
    if kind == "int":
        try:
            value = int(str(raw), 0)
        except ValueError as err:
            raise ValueError(f"{field_spec.name}: not an integer: {raw!r}") from err
        if field_spec.min_value is not None and value < field_spec.min_value:
            raise ValueError(f"{field_spec.name}: below minimum {field_spec.min_value}")
        if field_spec.max_value is not None and value > field_spec.max_value:
            raise ValueError(f"{field_spec.name}: above maximum {field_spec.max_value}")
        return value
    if kind == "bool":
        if isinstance(raw, bool):
            return raw
        lowered = str(raw).strip().lower()
        if lowered in ("true", "1", "yes", "on"):
            return True
        if lowered in ("false", "0", "no", "off", ""):
            return False
        raise ValueError(f"{field_spec.name}: cannot interpret {raw!r} as bool")
    if kind == "enum":
        value = str(raw)
        if field_spec.choices is not None and value not in field_spec.choices:
            allowed = ", ".join(field_spec.choices)
            raise ValueError(f"{field_spec.name}: must be one of [{allowed}]")
        return value
    # Unknown kind → pass through verbatim.
    return raw


def coerce_inputs(spec: ActionSpec, payload: dict[str, Any]) -> dict[str, Any]:
    """Coerce an entire payload against ``spec.inputs``.

    Unknown keys are ignored silently; missing required keys raise.
    """
    coerced: dict[str, Any] = {}
    for field_spec in spec.inputs:
        raw = payload.get(field_spec.name)
        coerced[field_spec.name] = coerce_input(field_spec, raw)
    return coerced
