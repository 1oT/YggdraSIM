# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""Card backend selector: persists and resolves the active transport (physical reader vs simulated card) and associated config paths."""
from __future__ import annotations

import dataclasses
import json
import logging
import os
import re
import shutil
import tempfile
import threading
import time
import uuid
from typing import Any, Callable
from urllib import error as urllib_error
from urllib import request as urllib_request
from urllib.parse import urlparse, urlunparse

from .card_bridge_auth import CARD_LEASE_HEADER
from .runtime_paths import ensure_seeded_workspace_file, ensure_workspace_dir, runtime_path, workspace_path


_LOGGER = logging.getLogger(__name__)


CARD_BACKEND_ENV = "YGGDRASIM_CARD_BACKEND"
CARD_RELAY_URL_ENV = "YGGDRASIM_CARD_RELAY_URL"
CARD_RELAY_TOKEN_ENV = "YGGDRASIM_CARD_RELAY_TOKEN"
# The reader a shell started from the GUI terminal works on (the top-bar pill).
PINNED_READER_ENV = "YGGDRASIM_READER"
CARD_RELAY_TOKEN_FILE_ENV = "YGGDRASIM_CARD_RELAY_TOKEN_FILE"
SIM_QUIRKS_ENV = "YGGDRASIM_SIM_QUIRKS"
SIM_BEHAVIOUR_PROFILE_ENV = "YGGDRASIM_SIM_BEHAVIOUR_PROFILE"
SIM_ISDR_CONFIG_ENV = "YGGDRASIM_SIM_ISDR_CONFIG"
SIM_EIM_IDENTITY_ENV = "YGGDRASIM_SIM_EIM_IDENTITY"
SIM_EUICC_STORE_ENV = "YGGDRASIM_SIM_EUICC_STORE"
SIM_PROFILE_STORE_ENV = "YGGDRASIM_SIM_PROFILE_STORE"

CARD_BACKEND_READER = "reader"
CARD_BACKEND_SIM = "sim"
# Sentinel value that means "do not load any simulator quirks file". It is
# accepted by YGGDRASIM_SIM_QUIRKS, by the persisted setting, and by the
# ``set_sim_quirks_path`` helper. When seen, the getter short-circuits to
# the empty-string path so no fall-through to the seeded workspace default
# occurs and the quirks registry stays empty without tripping the
# YGGDRASIM_ALLOW_QUIRKS gate.
SIM_QUIRKS_PATH_NONE = "none"
SIM_QUIRKS_PATH_DISABLED_ALIASES = ("none", "off", "disabled", "disable")
CARD_BACKEND_SETTINGS_FILENAME = "card_backend.json"
_SETTINGS_KEY_CARD_BACKEND = "card_backend"
_SETTINGS_KEY_SIM_QUIRKS_PATH = "sim_quirks_path"
_SETTINGS_KEY_SIM_BEHAVIOUR_PROFILE_PATH = "sim_behaviour_profile_path"
_SETTINGS_KEY_SIM_ISDR_CONFIG_PATH = "sim_isdr_config_path"
_SETTINGS_KEY_SIM_EIM_IDENTITY_PATH = "sim_eim_identity_path"
_SETTINGS_KEY_SIM_EUICC_STORE_ROOT = "sim_euicc_store_root"
_SETTINGS_KEY_SIM_PROFILE_STORE_PATH = "sim_profile_store_path"
SETTING_SOURCE_DEFAULT = "default"
SETTING_SOURCE_WORKSPACE_DEFAULT = "workspace default"
SETTING_SOURCE_DERIVED_DEFAULT = "derived default"
SETTING_SOURCE_SAVED_OVERRIDE = "saved override"
SETTING_SOURCE_SESSION_OVERRIDE = "session override"
SETTING_SOURCE_SAVED_SELECTION = "saved selection"
SETTING_SOURCE_DISABLED = "disabled"
CARD_RELAY_MARKER_FILENAME = "hil_bridge_card_relay.json"
DEFAULT_CARD_RELAY_TIMEOUT_SECONDS = 30
MAX_CARD_RELAY_RESPONSE_BYTES = 1024 * 1024
MAX_CARD_RELAY_ERROR_DETAIL_CHARS = 512


_READER_ALIASES = ("reader", "pcsc", "real", "physical", "card")
_SIM_ALIASES = ("sim", "simulated", "simulator", "virtual", "mock")
#: Names a plugin backend may never take: the two built-in backends and every
#: spelling the selector already folds onto them.
RESERVED_CARD_BACKEND_NAMES = frozenset(_READER_ALIASES + _SIM_ALIASES)
_PLUGIN_BACKEND_NAME = re.compile(r"[a-z][a-z0-9_-]{0,31}")
MAX_PLUGIN_CARD_BACKENDS = 8


@dataclasses.dataclass(frozen=True)
class PluginCardBackend:
    """A card backend a plugin adds beside ``reader`` and ``sim``.

    ``connect(protocol=..., reader_name=...)`` returns a connected object with
    the pyscard connection methods the transports call (``transmit`` returning
    ``(data, sw1, sw2)``, ``getATR``, ``disconnect``; ``getProtocol``
    optional). Like the simulator, the backend is one card behind one reader
    name and needs no PC/SC: every connection reaches it, whatever reader the
    caller names. Handles share that card: a second handle opened while one
    is live (a reader-list poll beside a shell session) must not reset it.
    ``atr`` returns the card's ATR without opening a handle, for the reader
    list; without it the list opens and closes one. ``status`` is one line
    for the banners and state polls: it is called on every redraw, so it is
    cheap and sends no APDU. ``on_select`` and ``on_deselect`` run when the
    selector switches to or away from the backend; a selection that is
    already saved or exported at start-up runs no ``on_select``, so the
    backend starts its card lazily in ``connect``.
    """

    name: str
    label: str
    connect: Callable[..., Any]
    reader_name: str
    status: Callable[[], str] | None = None
    on_select: Callable[[], None] | None = None
    on_deselect: Callable[[], None] | None = None
    aliases: tuple[str, ...] = ()
    provider: str = ""
    atr: Callable[[], Any] | None = None


class CardBackendRegistry:
    """The plugin target that collects card backends (``extend_target`` receives it).

    A provider calls ``add_backend(name=..., label=..., connect=...,
    reader_name=..., status=..., on_select=..., on_deselect=...,
    aliases=..., atr=...)``. A name or alias that is a built-in spelling, already
    taken, or not ``[a-z][a-z0-9_-]{0,31}`` is refused with ``ValueError``,
    which the plugin runtime records as that capability's extend error.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._backends: dict[str, PluginCardBackend] = {}
        self._aliases: dict[str, str] = {}

    def add_backend(
        self,
        *,
        name: str,
        label: str,
        connect: Callable[..., Any],
        reader_name: str = "",
        status: Callable[[], str] | None = None,
        on_select: Callable[[], None] | None = None,
        on_deselect: Callable[[], None] | None = None,
        aliases: tuple[str, ...] | list[str] = (),
        provider: str = "",
        atr: Callable[[], Any] | None = None,
    ) -> PluginCardBackend:
        key = str(name or "").strip().lower()
        if _PLUGIN_BACKEND_NAME.fullmatch(key) is None:
            raise ValueError(f"card backend name {name!r} must match {_PLUGIN_BACKEND_NAME.pattern}")
        spellings = [key] + [str(alias or "").strip().lower() for alias in aliases]
        for spelling in spellings:
            if _PLUGIN_BACKEND_NAME.fullmatch(spelling) is None:
                raise ValueError(f"card backend alias {spelling!r} must match {_PLUGIN_BACKEND_NAME.pattern}")
            if spelling in RESERVED_CARD_BACKEND_NAMES:
                raise ValueError(f"card backend name {spelling!r} is a built-in backend's")
        if not callable(connect):
            raise ValueError(f"card backend {key!r} needs a callable connect")
        for hook_name, hook in (("status", status), ("on_select", on_select), ("on_deselect", on_deselect), ("atr", atr)):
            if hook is not None and not callable(hook):
                raise ValueError(f"card backend {key!r}: {hook_name} must be callable")
        shown_label = str(label or "").strip() or key
        shown_reader = str(reader_name or "").strip() or shown_label
        backend = PluginCardBackend(
            name=key,
            label=shown_label[:60],
            connect=connect,
            reader_name=shown_reader[:128],
            status=status,
            on_select=on_select,
            on_deselect=on_deselect,
            aliases=tuple(spellings[1:]),
            provider=str(provider or ""),
            atr=atr,
        )
        with self._lock:
            for spelling in spellings:
                if spelling in self._backends or spelling in self._aliases:
                    raise ValueError(f"card backend name {spelling!r} is already registered")
            if len(self._backends) >= MAX_PLUGIN_CARD_BACKENDS:
                raise ValueError(f"at most {MAX_PLUGIN_CARD_BACKENDS} plugin card backends")
            self._backends[key] = backend
            for alias in backend.aliases:
                self._aliases[alias] = key
        return backend

    def get(self, name: str) -> PluginCardBackend | None:
        text = str(name or "").strip().lower()
        with self._lock:
            backend = self._backends.get(text)
            if backend is None and text in self._aliases:
                backend = self._backends.get(self._aliases[text])
            return backend

    def backends(self) -> list[PluginCardBackend]:
        with self._lock:
            return [self._backends[key] for key in sorted(self._backends)]


_BACKEND_REGISTRY: tuple[int, CardBackendRegistry] | None = None
_BACKEND_REGISTRY_LOCK = threading.Lock()
# The registry being filled on this thread: a provider whose ``extend_target``
# (or ``health``) asks for the backend setting gets it as it stands so far
# instead of re-entering the build.
_BACKEND_REGISTRY_BUILDING = threading.local()


def plugin_card_backends() -> CardBackendRegistry:
    """The card backends the loaded plugins add, collected once per plugin manager.

    Built on first use, after the plugin gate has latched; a manager reset
    (``reset_plugin_manager_for_tests``) builds it again. Without the plugin
    runtime (the standalone MCP package vendors this module alone) the
    registry is empty.
    """
    global _BACKEND_REGISTRY
    try:
        from yggdrasim_common.plugin_runtime import ensure_plugins_loaded, extend_target_with_plugins
    except ImportError:
        return CardBackendRegistry()
    building = getattr(_BACKEND_REGISTRY_BUILDING, "registry", None)
    if building is not None:
        return building
    # Loaded (and the manager's own lock released) before this module's lock
    # is taken, so the two locks are never held in the opposite order.
    manager_identity = id(ensure_plugins_loaded())
    cached = _BACKEND_REGISTRY
    if cached is not None and cached[0] == manager_identity:
        return cached[1]
    with _BACKEND_REGISTRY_LOCK:
        cached = _BACKEND_REGISTRY
        if cached is not None and cached[0] == manager_identity:
            return cached[1]
        registry = CardBackendRegistry()
        _BACKEND_REGISTRY_BUILDING.registry = registry
        try:
            extend_target_with_plugins(registry)
        finally:
            _BACKEND_REGISTRY_BUILDING.registry = None
        _BACKEND_REGISTRY = (manager_identity, registry)
        return registry


def reset_card_backend_registry_for_tests() -> None:
    """Drop the cached registry so the next lookup asks the plugins again."""
    global _BACKEND_REGISTRY
    with _BACKEND_REGISTRY_LOCK:
        _BACKEND_REGISTRY = None


def _builtin_card_backend(text: str) -> str:
    if text in _READER_ALIASES:
        return CARD_BACKEND_READER
    if text in _SIM_ALIASES:
        return CARD_BACKEND_SIM
    return ""


def _plugin_card_backend_name(text: str) -> str:
    if len(text) == 0:
        return ""
    backend = plugin_card_backends().get(text)
    return backend.name if backend is not None else ""


def normalize_card_backend(value: Any, default: str = CARD_BACKEND_READER) -> str:
    """Canonicalise a backend specifier string to one of the known backend types."""
    text = str(value or "").strip().lower()
    if len(text) == 0:
        return str(default or CARD_BACKEND_READER).strip().lower() or CARD_BACKEND_READER
    builtin = _builtin_card_backend(text)
    if len(builtin) > 0:
        return builtin
    plugin_name = _plugin_card_backend_name(text)
    if len(plugin_name) > 0:
        return plugin_name
    return str(default or CARD_BACKEND_READER).strip().lower() or CARD_BACKEND_READER


def _normalize_card_backend_value(value: Any) -> str:
    text = str(value or "").strip().lower()
    if len(text) == 0:
        return ""
    builtin = _builtin_card_backend(text)
    if len(builtin) > 0:
        return builtin
    return _plugin_card_backend_name(text)


def is_known_card_backend(value: Any) -> bool:
    """True when *value* names ``reader``, ``sim`` or a loaded plugin's backend."""
    return len(_normalize_card_backend_value(value)) > 0


def available_card_backends() -> list[dict[str, Any]]:
    """Every backend the selector offers: the two built-in ones, then the plugins' in name order."""
    rows: list[dict[str, Any]] = [
        {"name": CARD_BACKEND_READER, "label": "Reader", "plugin": False, "virtual": False, "reader_name": ""},
        {"name": CARD_BACKEND_SIM, "label": "SIM", "plugin": False, "virtual": True, "reader_name": SIMULATED_READER_NAME},
    ]
    for backend in plugin_card_backends().backends():
        rows.append(
            {
                "name": backend.name,
                "label": backend.label,
                "plugin": True,
                "virtual": True,
                "reader_name": backend.reader_name,
            }
        )
    return rows


def _card_backend_settings_path() -> str:
    return workspace_path("main", CARD_BACKEND_SETTINGS_FILENAME)


def _load_card_backend_settings() -> dict[str, Any]:
    settings_path = _card_backend_settings_path()
    if os.path.isfile(settings_path) is False:
        return {}
    try:
        with open(settings_path, "r", encoding="utf-8") as handle:
            payload = json.load(handle)
    except json.JSONDecodeError as decode_error:
        _quarantine_corrupt_card_backend(settings_path, decode_error)
        return {}
    except OSError as io_error:
        _LOGGER.warning(
            "card_backend: unable to read %s (%s); using empty settings.",
            settings_path,
            io_error,
        )
        return {}
    if isinstance(payload, dict):
        return dict(payload)
    return {}


def _quarantine_corrupt_card_backend(
    settings_path: str,
    decode_error: json.JSONDecodeError,
) -> None:
    sidecar_path = f"{settings_path}.corrupt.{int(time.time())}"
    try:
        shutil.move(settings_path, sidecar_path)
    except OSError as move_error:
        _LOGGER.error(
            "card_backend: %s is corrupt (%s) and could not be renamed "
            "aside (%s); empty settings will be used until the file is "
            "repaired.",
            settings_path,
            decode_error,
            move_error,
        )
        return
    _LOGGER.warning(
        "card_backend: %s was unparseable (%s); moved to %s. Review or "
        "restore the file before relying on saved backend choices.",
        settings_path,
        decode_error,
        sidecar_path,
    )


def _save_card_backend_settings(payload: dict[str, Any]) -> None:
    settings_path = _card_backend_settings_path()
    settings_dir = os.path.dirname(settings_path)
    if len(settings_dir) > 0:
        os.makedirs(settings_dir, exist_ok=True)
    with open(settings_path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)
        handle.write("\n")


def _get_persisted_setting(key: str) -> str:
    payload = _load_card_backend_settings()
    value = payload.get(str(key), "")
    return str(value or "").strip()


def _persist_setting(key: str, value: str) -> None:
    payload = _load_card_backend_settings()
    payload[str(key)] = str(value or "").strip()
    _save_card_backend_settings(payload)


def _try_persist_setting(key: str, value: str) -> None:
    try:
        _persist_setting(key, value)
    except OSError as io_error:
        _LOGGER.warning(
            "card_backend: could not persist %s=%r (%s: %s).",
            key,
            value,
            io_error.__class__.__name__,
            io_error,
        )


def _normalize_optional_path(path_text: str) -> str:
    normalized = str(path_text or "").strip()
    if len(normalized) == 0:
        return ""
    return os.path.abspath(os.path.expanduser(normalized))


def _get_persisted_card_backend(default: str = CARD_BACKEND_READER) -> str:
    return normalize_card_backend(_get_persisted_setting(_SETTINGS_KEY_CARD_BACKEND), default=default)


def _persist_card_backend(backend: str) -> None:
    _persist_setting(_SETTINGS_KEY_CARD_BACKEND, normalize_card_backend(backend))


def get_card_backend(default: str = CARD_BACKEND_READER) -> str:
    configured = str(os.environ.get(CARD_BACKEND_ENV, "") or "").strip()
    if len(configured) > 0:
        return normalize_card_backend(configured, default=default)
    return _get_persisted_card_backend(default=default)


def _run_backend_hook(backend: PluginCardBackend | None, hook_name: str) -> None:
    if backend is None:
        return
    hook = getattr(backend, hook_name, None)
    if hook is None:
        return
    # Plugin contract: a hook that fails is logged; the selection stands.
    try:
        hook()
    except Exception as hook_error:  # noqa: BLE001
        _LOGGER.warning(
            "card_backend: %s hook of backend %r failed (%s: %s).",
            hook_name, backend.name, hook_error.__class__.__name__, hook_error,
        )


def set_card_backend(backend: str, *, persist: bool = True) -> str:
    """Write the active card-backend choice to the runtime config.

    Switching away from a plugin backend runs its ``on_deselect`` hook and
    switching to one runs its ``on_select`` hook; re-selecting the active
    backend runs neither.
    """
    normalized = normalize_card_backend(backend)
    previous = get_card_backend()
    if previous != normalized:
        _run_backend_hook(active_plugin_card_backend(), "on_deselect")
    os.environ[CARD_BACKEND_ENV] = normalized
    if previous != normalized:
        _run_backend_hook(active_plugin_card_backend(), "on_select")
    if persist:
        try:
            _persist_card_backend(normalized)
        except OSError as io_error:
            _LOGGER.warning(
                "card_backend: could not persist backend=%r (%s: %s).",
                normalized, io_error.__class__.__name__, io_error,
            )
    return normalized


def get_card_backend_source() -> str:
    """Return the config source (env-var, config file, or default) that set the current backend."""
    configured = str(os.environ.get(CARD_BACKEND_ENV, "") or "").strip()
    persisted = _get_persisted_setting(_SETTINGS_KEY_CARD_BACKEND)
    normalized_persisted = _normalize_card_backend_value(persisted)
    normalized_configured = _normalize_card_backend_value(configured)
    if len(configured) > 0:
        if len(normalized_persisted) > 0 and normalized_configured == normalized_persisted:
            return SETTING_SOURCE_SAVED_SELECTION
        if len(normalized_persisted) == 0 and normalized_configured == CARD_BACKEND_READER:
            return SETTING_SOURCE_DEFAULT
        return SETTING_SOURCE_SESSION_OVERRIDE
    if len(normalized_persisted) > 0:
        return SETTING_SOURCE_SAVED_SELECTION
    return SETTING_SOURCE_DEFAULT


def is_simulated_card_backend() -> bool:
    """True for the Python simulator alone (``sim``); a plugin backend is not it."""
    return get_card_backend() == CARD_BACKEND_SIM


def active_plugin_card_backend() -> PluginCardBackend | None:
    """The plugin backend the selector names now, or None for ``reader`` and ``sim``."""
    backend = get_card_backend()
    if backend in (CARD_BACKEND_READER, CARD_BACKEND_SIM):
        return None
    return plugin_card_backends().get(backend)


def is_virtual_card_backend() -> bool:
    """True when no PC/SC reader is in use: the simulator or a plugin backend.

    Then there is one card behind one reader name (:func:`virtual_reader_name`)
    and every connection reaches it, whatever reader it names.
    """
    return is_simulated_card_backend() or active_plugin_card_backend() is not None


#: The reader the GUI lists while the SIM backend is selected. Every
#: connection then goes to the simulated card whatever reader it names
#: (:func:`create_card_connection`), so the simulator is the one reader there is.
SIMULATED_READER_NAME = "YggdraSIM Simulator"


def virtual_reader_name() -> str:
    """The one reader name of the active virtual backend; "" with the reader backend."""
    if is_simulated_card_backend():
        return SIMULATED_READER_NAME
    backend = active_plugin_card_backend()
    return backend.reader_name if backend is not None else ""


def is_simulated_reader_name(reader_name: str) -> bool:
    """True for the simulator's reader name while the SIM backend is selected."""
    return is_simulated_card_backend() and str(reader_name or "").strip() == SIMULATED_READER_NAME


def is_virtual_reader_name(reader_name: str) -> bool:
    """True for the active virtual backend's reader name (the simulator's or a plugin's)."""
    name = virtual_reader_name()
    return len(name) > 0 and str(reader_name or "").strip() == name


def get_default_sim_quirks_path() -> str:
    return ensure_seeded_workspace_file(
        ("SIMCARD", "sim_quirks_template.py"),
        "SIMCARD",
        "sim_quirks.py",
    )


def get_default_sim_isdr_config_path() -> str:
    return ensure_seeded_workspace_file(
        ("SIMCARD", "isdr_config_template.json"),
        "SIMCARD",
        "isdr_config.json",
    )


def get_default_sim_eim_identity_path() -> str:
    return ensure_seeded_workspace_file(
        ("SIMCARD", "eim_identity_template.json"),
        "SIMCARD",
        "eim_identity.json",
    )


def get_sim_isdr_config_path() -> str:
    """Return the filesystem path of the ISD-R configuration file for the current backend."""
    configured = str(os.environ.get(SIM_ISDR_CONFIG_ENV, "") or "").strip()
    if len(configured) > 0:
        return os.path.abspath(os.path.expanduser(configured))
    persisted = _get_persisted_setting(_SETTINGS_KEY_SIM_ISDR_CONFIG_PATH)
    if len(persisted) > 0:
        return os.path.abspath(os.path.expanduser(persisted))
    default_path = get_default_sim_isdr_config_path()
    if os.path.isfile(default_path):
        return default_path
    return ""


def set_sim_isdr_config_path(path: str, *, persist: bool = True) -> str:
    """Set the SIM ISD-R config path override in the backend configuration."""
    normalized = str(path or "").strip()
    if len(normalized) == 0:
        os.environ.pop(SIM_ISDR_CONFIG_ENV, None)
        if persist:
            _try_persist_setting(_SETTINGS_KEY_SIM_ISDR_CONFIG_PATH, "")
        return ""
    absolute_path = os.path.abspath(os.path.expanduser(normalized))
    os.environ[SIM_ISDR_CONFIG_ENV] = absolute_path
    if persist:
        _try_persist_setting(_SETTINGS_KEY_SIM_ISDR_CONFIG_PATH, absolute_path)
    return absolute_path


def get_sim_isdr_config_source() -> str:
    """Return the effective source label for the SIM ISD-R config path (env-var, config, or default)."""
    configured = _normalize_optional_path(os.environ.get(SIM_ISDR_CONFIG_ENV, ""))
    persisted = _normalize_optional_path(_get_persisted_setting(_SETTINGS_KEY_SIM_ISDR_CONFIG_PATH))
    if len(configured) > 0:
        if len(persisted) > 0 and configured == persisted:
            return SETTING_SOURCE_SAVED_OVERRIDE
        return SETTING_SOURCE_SESSION_OVERRIDE
    if len(persisted) > 0:
        return SETTING_SOURCE_SAVED_OVERRIDE
    return SETTING_SOURCE_WORKSPACE_DEFAULT


def get_sim_eim_identity_path() -> str:
    """Return the path to the SIM eIM identity file for the current backend."""
    configured = str(os.environ.get(SIM_EIM_IDENTITY_ENV, "") or "").strip()
    if len(configured) > 0:
        return os.path.abspath(os.path.expanduser(configured))
    persisted = _get_persisted_setting(_SETTINGS_KEY_SIM_EIM_IDENTITY_PATH)
    if len(persisted) > 0:
        return os.path.abspath(os.path.expanduser(persisted))
    default_path = get_default_sim_eim_identity_path()
    if os.path.isfile(default_path):
        return default_path
    return ""


def set_sim_eim_identity_path(path: str, *, persist: bool = True) -> str:
    """Set the SIM eIM identity path override in the backend configuration."""
    normalized = str(path or "").strip()
    if len(normalized) == 0:
        os.environ.pop(SIM_EIM_IDENTITY_ENV, None)
        if persist:
            _try_persist_setting(_SETTINGS_KEY_SIM_EIM_IDENTITY_PATH, "")
        return ""
    absolute_path = os.path.abspath(os.path.expanduser(normalized))
    os.environ[SIM_EIM_IDENTITY_ENV] = absolute_path
    if persist:
        _try_persist_setting(_SETTINGS_KEY_SIM_EIM_IDENTITY_PATH, absolute_path)
    return absolute_path


def get_sim_eim_identity_source() -> str:
    """Return the effective source label for the SIM eIM identity path."""
    configured = _normalize_optional_path(os.environ.get(SIM_EIM_IDENTITY_ENV, ""))
    persisted = _normalize_optional_path(_get_persisted_setting(_SETTINGS_KEY_SIM_EIM_IDENTITY_PATH))
    if len(configured) > 0:
        if len(persisted) > 0 and configured == persisted:
            return SETTING_SOURCE_SAVED_OVERRIDE
        return SETTING_SOURCE_SESSION_OVERRIDE
    if len(persisted) > 0:
        return SETTING_SOURCE_SAVED_OVERRIDE
    return SETTING_SOURCE_WORKSPACE_DEFAULT


def get_default_sim_euicc_store_root() -> str:
    return ensure_workspace_dir("SIMCARD", "euicc_store")


def get_sim_euicc_store_root() -> str:
    """Return the root directory path for the SIM eUICC store."""
    configured = str(os.environ.get(SIM_EUICC_STORE_ENV, "") or "").strip()
    if len(configured) > 0:
        return os.path.abspath(os.path.expanduser(configured))
    persisted = _get_persisted_setting(_SETTINGS_KEY_SIM_EUICC_STORE_ROOT)
    if len(persisted) > 0:
        return os.path.abspath(os.path.expanduser(persisted))
    return get_default_sim_euicc_store_root()


def set_sim_euicc_store_root(path: str, *, persist: bool = True) -> str:
    """Set the SIM eUICC store root path override in the backend configuration."""
    normalized = str(path or "").strip()
    if len(normalized) == 0:
        os.environ.pop(SIM_EUICC_STORE_ENV, None)
        if persist:
            _try_persist_setting(_SETTINGS_KEY_SIM_EUICC_STORE_ROOT, "")
        return ""
    absolute_path = os.path.abspath(os.path.expanduser(normalized))
    os.environ[SIM_EUICC_STORE_ENV] = absolute_path
    if persist:
        _try_persist_setting(_SETTINGS_KEY_SIM_EUICC_STORE_ROOT, absolute_path)
    return absolute_path


def get_sim_euicc_store_root_source() -> str:
    """Return the effective source label for the SIM eUICC store root path."""
    configured = _normalize_optional_path(os.environ.get(SIM_EUICC_STORE_ENV, ""))
    persisted = _normalize_optional_path(_get_persisted_setting(_SETTINGS_KEY_SIM_EUICC_STORE_ROOT))
    if len(configured) > 0:
        if len(persisted) > 0 and configured == persisted:
            return SETTING_SOURCE_SAVED_OVERRIDE
        return SETTING_SOURCE_SESSION_OVERRIDE
    if len(persisted) > 0:
        return SETTING_SOURCE_SAVED_OVERRIDE
    return SETTING_SOURCE_WORKSPACE_DEFAULT


def _is_sim_quirks_disabled_sentinel(value: Any) -> bool:
    """Return ``True`` when ``value`` is one of the "disabled" sentinels.

    The sentinel is case-insensitive and matches any of
    ``SIM_QUIRKS_PATH_DISABLED_ALIASES`` (``none`` / ``off`` /
    ``disabled`` / ``disable``). Any leading/trailing whitespace is
    tolerated so operators can paste from guides without surprise.
    """
    text = str(value or "").strip().lower()
    if len(text) == 0:
        return False
    return text in SIM_QUIRKS_PATH_DISABLED_ALIASES


def is_sim_quirks_disabled() -> bool:
    """Return ``True`` when the operator has explicitly opted out of
    loading any simulator quirks file.

    This inspects the same env-var/persisted cascade as
    :func:`get_sim_quirks_path`. The env var always wins over the
    persisted setting, mirroring the resolver: if the env carries a
    concrete path the operator has actively re-enabled quirks for the
    current process, even when an older persisted ``"none"`` sentinel
    is still on disk. Callers that need both the path and the disabled
    state should prefer :func:`get_sim_quirks_path` followed by
    :func:`is_sim_quirks_disabled` to keep the two in sync.
    """
    configured = str(os.environ.get(SIM_QUIRKS_ENV, "") or "").strip()
    if _is_sim_quirks_disabled_sentinel(configured):
        return True
    if len(configured) > 0:
        # A concrete env path overrides any persisted opt-out: the
        # operator has explicitly pointed the current process at a
        # quirks file, so the resolver will return that path and the
        # disabled probe must agree.
        return False
    persisted = _get_persisted_setting(_SETTINGS_KEY_SIM_QUIRKS_PATH)
    if _is_sim_quirks_disabled_sentinel(persisted):
        return True
    return False


def get_sim_quirks_path() -> str:
    """Return the path to the SIM quirks override file."""
    configured = str(os.environ.get(SIM_QUIRKS_ENV, "") or "").strip()
    if _is_sim_quirks_disabled_sentinel(configured):
        return ""
    if len(configured) > 0:
        return os.path.abspath(os.path.expanduser(configured))
    persisted = _get_persisted_setting(_SETTINGS_KEY_SIM_QUIRKS_PATH)
    if _is_sim_quirks_disabled_sentinel(persisted):
        return ""
    if len(persisted) > 0:
        return os.path.abspath(os.path.expanduser(persisted))
    default_path = get_default_sim_quirks_path()
    if os.path.isfile(default_path):
        return default_path
    return ""


def get_default_sim_behaviour_profile_path() -> str:
    """Default location for a charted card-behaviour profile."""
    return os.path.join(
        ensure_workspace_dir("SIMCARD", "behaviour_profiles"),
        "card_behaviour_profile.json",
    )


def get_sim_behaviour_profile_path() -> str:
    """Return the configured card-behaviour profile path, or "".

    Mirrors :func:`get_sim_quirks_path`: the environment wins over the
    persisted setting, and the shipped default is only used when the file
    actually exists, so a stock checkout boots on the built-in personality.
    """
    configured = str(os.environ.get(SIM_BEHAVIOUR_PROFILE_ENV, "") or "").strip()
    if _is_sim_quirks_disabled_sentinel(configured):
        return ""
    if len(configured) > 0:
        return os.path.abspath(os.path.expanduser(configured))
    persisted = _get_persisted_setting(_SETTINGS_KEY_SIM_BEHAVIOUR_PROFILE_PATH)
    if _is_sim_quirks_disabled_sentinel(persisted):
        return ""
    if len(persisted) > 0:
        return os.path.abspath(os.path.expanduser(persisted))
    default_path = get_default_sim_behaviour_profile_path()
    if os.path.isfile(default_path):
        return default_path
    return ""


def set_sim_behaviour_profile_path(path: str, *, persist: bool = True) -> str:
    """Point the simulator at a behaviour profile, or clear the selection.

    Mirrors :func:`set_sim_quirks_path`. An empty path clears the setting
    so the resolver falls back to its default probe; a disable sentinel
    (``none`` / ``off`` / ``disabled``) records the canonical sentinel so
    the resolver returns "" and does not fall through to a profile left
    at the default location.
    """
    normalized = str(path or "").strip()
    if len(normalized) == 0:
        os.environ.pop(SIM_BEHAVIOUR_PROFILE_ENV, None)
        if persist:
            _try_persist_setting(_SETTINGS_KEY_SIM_BEHAVIOUR_PROFILE_PATH, "")
        return ""
    if _is_sim_quirks_disabled_sentinel(normalized):
        os.environ[SIM_BEHAVIOUR_PROFILE_ENV] = SIM_QUIRKS_PATH_NONE
        if persist:
            _try_persist_setting(
                _SETTINGS_KEY_SIM_BEHAVIOUR_PROFILE_PATH, SIM_QUIRKS_PATH_NONE
            )
        return SIM_QUIRKS_PATH_NONE
    absolute_path = os.path.abspath(os.path.expanduser(normalized))
    os.environ[SIM_BEHAVIOUR_PROFILE_ENV] = absolute_path
    if persist:
        _try_persist_setting(_SETTINGS_KEY_SIM_BEHAVIOUR_PROFILE_PATH, absolute_path)
    return absolute_path


def get_sim_behaviour_profile_source() -> str:
    """Return the effective source label for the behaviour-profile path."""
    raw_configured = str(os.environ.get(SIM_BEHAVIOUR_PROFILE_ENV, "") or "").strip()
    raw_persisted = _get_persisted_setting(_SETTINGS_KEY_SIM_BEHAVIOUR_PROFILE_PATH)
    if _is_sim_quirks_disabled_sentinel(raw_configured):
        return SETTING_SOURCE_DISABLED
    if _is_sim_quirks_disabled_sentinel(raw_persisted):
        return SETTING_SOURCE_DISABLED
    if len(_normalize_optional_path(raw_configured)) > 0:
        return SETTING_SOURCE_SESSION_OVERRIDE
    if len(_normalize_optional_path(raw_persisted)) > 0:
        return SETTING_SOURCE_SAVED_OVERRIDE
    if os.path.isfile(get_default_sim_behaviour_profile_path()):
        return SETTING_SOURCE_WORKSPACE_DEFAULT
    return SETTING_SOURCE_DISABLED


def get_default_sim_profile_store_path() -> str:
    return ensure_workspace_dir("SIMCARD", "profile_store")


def get_sim_profile_store_path() -> str:
    """Return the path to the profile binary store directory."""
    configured = str(os.environ.get(SIM_PROFILE_STORE_ENV, "") or "").strip()
    if len(configured) > 0:
        return os.path.abspath(os.path.expanduser(configured))
    persisted = _get_persisted_setting(_SETTINGS_KEY_SIM_PROFILE_STORE_PATH)
    if len(persisted) > 0:
        return os.path.abspath(os.path.expanduser(persisted))
    return ""


def set_sim_profile_store_path(path: str, *, persist: bool = True) -> str:
    """Set the profile store path override in the backend configuration."""
    normalized = str(path or "").strip()
    if len(normalized) == 0:
        os.environ.pop(SIM_PROFILE_STORE_ENV, None)
        if persist:
            _try_persist_setting(_SETTINGS_KEY_SIM_PROFILE_STORE_PATH, "")
        return ""
    absolute_path = os.path.abspath(os.path.expanduser(normalized))
    os.environ[SIM_PROFILE_STORE_ENV] = absolute_path
    if persist:
        _try_persist_setting(_SETTINGS_KEY_SIM_PROFILE_STORE_PATH, absolute_path)
    return absolute_path


def get_sim_profile_store_path_source() -> str:
    """Return the effective source label for the profile store path."""
    configured = _normalize_optional_path(os.environ.get(SIM_PROFILE_STORE_ENV, ""))
    persisted = _normalize_optional_path(_get_persisted_setting(_SETTINGS_KEY_SIM_PROFILE_STORE_PATH))
    if len(configured) > 0:
        if len(persisted) > 0 and configured == persisted:
            return SETTING_SOURCE_SAVED_OVERRIDE
        return SETTING_SOURCE_SESSION_OVERRIDE
    if len(persisted) > 0:
        return SETTING_SOURCE_SAVED_OVERRIDE
    return SETTING_SOURCE_DERIVED_DEFAULT


def set_sim_quirks_path(path: str, *, persist: bool = True) -> str:
    """Set the quirks override file path in the backend configuration."""
    normalized = str(path or "").strip()
    if len(normalized) == 0:
        os.environ.pop(SIM_QUIRKS_ENV, None)
        if persist:
            _try_persist_setting(_SETTINGS_KEY_SIM_QUIRKS_PATH, "")
        return ""
    if _is_sim_quirks_disabled_sentinel(normalized):
        # Explicit opt-out: record the canonical sentinel in both env
        # and persisted store so `get_sim_quirks_path` returns "" and
        # the getter does not fall through to the reseeded workspace
        # default.
        os.environ[SIM_QUIRKS_ENV] = SIM_QUIRKS_PATH_NONE
        if persist:
            _try_persist_setting(_SETTINGS_KEY_SIM_QUIRKS_PATH, SIM_QUIRKS_PATH_NONE)
        return SIM_QUIRKS_PATH_NONE
    absolute_path = os.path.abspath(os.path.expanduser(normalized))
    os.environ[SIM_QUIRKS_ENV] = absolute_path
    if persist:
        _try_persist_setting(_SETTINGS_KEY_SIM_QUIRKS_PATH, absolute_path)
    return absolute_path


def get_sim_quirks_source() -> str:
    """Return the effective source label for the SIM quirks path."""
    raw_configured = str(os.environ.get(SIM_QUIRKS_ENV, "") or "").strip()
    raw_persisted = _get_persisted_setting(_SETTINGS_KEY_SIM_QUIRKS_PATH)
    if _is_sim_quirks_disabled_sentinel(raw_configured):
        return SETTING_SOURCE_DISABLED
    if _is_sim_quirks_disabled_sentinel(raw_persisted):
        return SETTING_SOURCE_DISABLED
    configured = _normalize_optional_path(raw_configured)
    persisted = _normalize_optional_path(raw_persisted)
    if len(configured) > 0:
        if len(persisted) > 0 and configured == persisted:
            return SETTING_SOURCE_SAVED_OVERRIDE
        return SETTING_SOURCE_SESSION_OVERRIDE
    if len(persisted) > 0:
        return SETTING_SOURCE_SAVED_OVERRIDE
    return SETTING_SOURCE_WORKSPACE_DEFAULT


def card_relay_marker_path() -> str:
    """Return the shared Card Bridge/HIL relay marker path.

    This lives in the portable card-backend module because clean desktop
    bundles intentionally omit the Linux-only HIL runtime.
    """
    return runtime_path("state", CARD_RELAY_MARKER_FILENAME)


def write_card_relay_marker(payload: dict[str, Any]) -> str:
    """Atomically publish *payload* and return the relay marker path."""
    if isinstance(payload, dict) is False:
        raise TypeError("card relay marker payload must be a dictionary")
    marker_path = card_relay_marker_path()
    marker_directory = os.path.dirname(marker_path)
    os.makedirs(marker_directory, exist_ok=True)
    descriptor, temporary_path = tempfile.mkstemp(
        prefix=f".{CARD_RELAY_MARKER_FILENAME}.",
        suffix=".tmp",
        dir=marker_directory,
    )
    try:
        try:
            os.chmod(temporary_path, 0o600)
        except OSError:
            pass
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            descriptor = -1
            json.dump(payload, handle, indent=2, sort_keys=True)
            handle.write("\n")
        os.replace(temporary_path, marker_path)
    except Exception:
        if descriptor >= 0:
            os.close(descriptor)
        try:
            os.remove(temporary_path)
        except OSError:
            pass
        raise
    return marker_path


def clear_card_relay_marker() -> None:
    """Remove the relay marker, tolerating a missing or locked file."""
    try:
        os.remove(card_relay_marker_path())
    except (FileNotFoundError, OSError):
        return


def _card_relay_marker_path() -> str:
    """Compatibility alias for older private callers."""
    return card_relay_marker_path()


def _normalize_card_relay_url(value: Any) -> str:
    text = str(value or "").strip()
    if len(text) == 0:
        return ""
    if text.startswith(("http://", "https://")) is False:
        return ""
    if text.rstrip("/").endswith("/apdu"):
        return text.rstrip("/")
    return text.rstrip("/") + "/apdu"


def _mint_card_relay_session_id() -> str:
    """Return a process-unique relay session id.

    Only has to be unique among the sessions one bridge sees, so the
    pid plus a random suffix is plenty and stays readable in the
    bridge log lines that quote it.
    """
    return f"ygg-{os.getpid()}-{uuid.uuid4().hex[:8]}"


def _build_card_relay_sibling_url(apdu_url: str, leaf: str) -> str:
    """Return the relay URL for *leaf* alongside the ``/apdu`` endpoint."""
    normalized_leaf = "/" + str(leaf or "").strip().strip("/")
    parsed = urlparse(apdu_url)
    normalized_path = parsed.path.rstrip("/")
    if normalized_path.endswith("/apdu"):
        sibling_path = normalized_path[: -len("/apdu")] + normalized_leaf
    elif normalized_path == "":
        sibling_path = normalized_leaf
    else:
        sibling_path = normalized_path + normalized_leaf
    return urlunparse((parsed.scheme, parsed.netloc, sibling_path, "", "", ""))


def _build_card_relay_status_url(apdu_url: str) -> str:
    return _build_card_relay_sibling_url(apdu_url, "status")


def _build_card_relay_card_reset_url(apdu_url: str) -> str:
    return _build_card_relay_sibling_url(apdu_url, "card/reset")


def read_card_relay_marker() -> dict[str, Any]:
    """Return the parsed marker payload, or an empty dict on any failure."""
    marker_path = card_relay_marker_path()
    if os.path.isfile(marker_path) is False:
        return {}
    try:
        with open(marker_path, "r", encoding="utf-8") as handle:
            payload = json.load(handle)
    except (OSError, json.JSONDecodeError) as marker_error:
        _LOGGER.warning(
            "card_backend: unreadable relay marker %s (%s: %s); falling back to defaults.",
            marker_path,
            marker_error.__class__.__name__,
            marker_error,
        )
        return {}
    if isinstance(payload, dict) is False:
        return {}
    return payload


def _read_card_relay_marker_payload() -> dict[str, Any]:
    """Compatibility alias for older private callers."""
    return read_card_relay_marker()


def _resolve_card_relay_url() -> tuple[str, str]:
    configured = _normalize_card_relay_url(os.environ.get(CARD_RELAY_URL_ENV, ""))
    if len(configured) > 0:
        return configured, "env"

    payload = _read_card_relay_marker_payload()
    if len(payload) == 0:
        return "", ""

    marker_url = _normalize_card_relay_url(payload.get("url") or payload.get("apduUrl") or "")
    if len(marker_url) == 0:
        return "", ""
    return marker_url, "marker"


def card_relay_configured() -> bool:
    """True when YGGDRASIM_CARD_RELAY_URL names a card relay.

    Every connection then goes to that relay, whatever reader it names, and a
    relay that cannot be reached is an error: no local reader is taken in its
    place (:func:`create_card_connection`). A relay found only through the
    runtime marker does fall back to a local reader, so it does not count here.
    """
    return len(_normalize_card_relay_url(os.environ.get(CARD_RELAY_URL_ENV, ""))) > 0


def _resolve_card_relay_token(*, allow_marker: bool) -> str:
    """Resolve the bearer token for the card relay client.

    Resolution order matches :func:`_resolve_card_relay_url` so the
    URL and the token are sourced consistently:

    1. ``YGGDRASIM_CARD_RELAY_TOKEN`` -- raw token value.
    2. ``YGGDRASIM_CARD_RELAY_TOKEN_FILE`` -- path to a 0600 token file.
    3. The runtime marker (only when *allow_marker* is True), which
       may carry either ``token`` (raw) or ``tokenFile`` (path).

    Returning an empty string is fine: the relay accepts unauthenticated
    requests when bound to loopback, which is the historical HilBridge
    deployment that we must not regress.
    """
    direct = str(os.environ.get(CARD_RELAY_TOKEN_ENV, "") or "").strip()
    if len(direct) > 0:
        return direct

    file_path = str(os.environ.get(CARD_RELAY_TOKEN_FILE_ENV, "") or "").strip()
    if len(file_path) > 0:
        try:
            with open(os.path.expanduser(file_path), "r", encoding="utf-8") as handle:
                return handle.read().strip()
        except OSError as token_error:
            _LOGGER.warning(
                "card_backend: cannot read token file %s (%s: %s); proceeding without bearer.",
                file_path,
                token_error.__class__.__name__,
                token_error,
            )
            return ""

    if allow_marker is False:
        return ""

    payload = _read_card_relay_marker_payload()
    if len(payload) == 0:
        return ""
    raw_marker_token = str(payload.get("token", "") or "").strip()
    if len(raw_marker_token) > 0:
        return raw_marker_token
    marker_token_file = str(payload.get("tokenFile", "") or "").strip()
    if len(marker_token_file) > 0:
        try:
            with open(os.path.expanduser(marker_token_file), "r", encoding="utf-8") as handle:
                return handle.read().strip()
        except OSError:
            return ""
    return ""


def _request_card_relay_json(
    url: str,
    *,
    method: str,
    timeout_seconds: int = DEFAULT_CARD_RELAY_TIMEOUT_SECONDS,
    request_json: dict[str, Any] | None = None,
    auth_token: str = "",
    extra_headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    encoded_body = None
    headers = {"Accept": "application/json"}
    if request_json is not None:
        encoded_body = json.dumps(request_json).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if len(auth_token) > 0:
        headers["Authorization"] = f"Bearer {auth_token}"
    for header_name, header_value in (extra_headers or {}).items():
        if len(str(header_value or "")) > 0:
            headers[str(header_name)] = str(header_value)
    request = urllib_request.Request(url, data=encoded_body, headers=headers, method=method)
    try:
        with urllib_request.urlopen(
            request,
            timeout=max(1, int(timeout_seconds or DEFAULT_CARD_RELAY_TIMEOUT_SECONDS)),
        ) as response:
            raw_bytes = response.read(MAX_CARD_RELAY_RESPONSE_BYTES + 1)
            if len(raw_bytes) > MAX_CARD_RELAY_RESPONSE_BYTES:
                raise RuntimeError(
                    "Card relay response exceeds the 1 MiB safety limit."
                )
            raw_payload = raw_bytes.decode("utf-8", errors="replace")
    except urllib_error.HTTPError as exc:
        try:
            error_bytes = exc.read(MAX_CARD_RELAY_RESPONSE_BYTES + 1)
        except OSError:
            error_bytes = b""
        if len(error_bytes) > MAX_CARD_RELAY_RESPONSE_BYTES:
            detail = "error response exceeded the 1 MiB safety limit"
        else:
            detail = _safe_card_relay_error_detail(
                error_bytes.decode("utf-8", errors="replace"),
                auth_token=auth_token,
            )
        # Carry the status code on the exception. Callers that must
        # distinguish "another consumer holds the card" (409) from
        # "this relay grants no leases" (403) cannot re-parse a
        # human-readable message to find out.
        relay_error = RuntimeError(
            f"Card relay HTTP {exc.code}: {detail or 'request rejected'}"
        )
        relay_error.status = int(exc.code)
        raise relay_error from exc
    except urllib_error.URLError as exc:
        reason = getattr(exc, "reason", exc)
        raise RuntimeError(
            f"Card relay connection failed ({type(reason).__name__})."
        ) from exc
    except TimeoutError as exc:
        raise RuntimeError("Card relay connection timed out.") from exc
    except OSError as exc:
        raise RuntimeError(
            f"Card relay connection failed ({type(exc).__name__})."
        ) from exc

    try:
        payload = json.loads(raw_payload) if len(raw_payload) > 0 else {}
    except json.JSONDecodeError as exc:
        raise RuntimeError("Card relay returned invalid JSON.") from exc
    if isinstance(payload, dict) is False:
        raise RuntimeError("Card relay response is not a JSON object.")
    error_text = str(payload.get("error", "") or "").strip()
    if len(error_text) > 0:
        raise RuntimeError(
            _safe_card_relay_error_detail(error_text, auth_token=auth_token)
            or "Card relay rejected the request."
        )
    return payload


def _safe_card_relay_error_detail(raw_text: str, *, auth_token: str = "") -> str:
    """Return a short single-line relay error without credentials."""

    text = str(raw_text or "").strip()
    if len(text) == 0:
        return ""
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        parsed = None
    if isinstance(parsed, dict):
        text = str(parsed.get("error") or parsed.get("message") or "").strip()
    token = str(auth_token or "").strip()
    if token:
        text = text.replace(token, "<redacted>")
    text = re.sub(r"(?i)(authorization\s*:\s*bearer|bearer)\s+\S+", r"\1 <redacted>", text)
    text = " ".join(text.split())
    if len(text) > MAX_CARD_RELAY_ERROR_DETAIL_CHARS:
        text = text[:MAX_CARD_RELAY_ERROR_DETAIL_CHARS].rstrip() + "..."
    return text


class RelayCardConnection:
    def __init__(
        self,
        endpoint: str,
        timeout_seconds: int = DEFAULT_CARD_RELAY_TIMEOUT_SECONDS,
        *,
        auth_token: str = "",
        session_id: str = "",
        lease_token: str = "",
        esim_port: int | str | None = None,
    ):
        normalized_endpoint = _normalize_card_relay_url(endpoint)
        if len(normalized_endpoint) == 0:
            raise RuntimeError("Invalid card relay endpoint.")
        self._endpoint = normalized_endpoint
        self._status_url = _build_card_relay_status_url(normalized_endpoint)
        self._card_reset_url = _build_card_relay_card_reset_url(normalized_endpoint)
        self._timeout_seconds = max(1, int(timeout_seconds or DEFAULT_CARD_RELAY_TIMEOUT_SECONDS))
        self._auth_token = str(auth_token or "").strip()
        # Cooperative card lease held by whoever owns this consumer. The
        # relay refuses a caller that does not present the lease it is
        # holding, so every request this connection makes carries it.
        self._lease_token = str(lease_token or "").strip()
        self._connected = False
        self._atr: list[int] = []
        # Identifies this shell's work to the relay. The bridge
        # power-cycles the card when the id first appears and again
        # when :meth:`disconnect` reports the session closed, so
        # secure-channel and logical-channel state cannot leak between
        # a shell session and whatever touches the card next.
        self._session_id = str(session_id or "").strip() or _mint_card_relay_session_id()
        self._session_announced = False
        # The eSIM port this connection reaches on the far side's card session
        # (yggdrasim_common/esim_ports.py); None sends no port, as before ports.
        self._esim_port: int | str | None = None
        if esim_port is not None:
            from .esim_ports import parse_esim_port

            self._esim_port = parse_esim_port(esim_port)
        self._esim_generation: int | None = None

    @property
    def session_id(self) -> str:
        """Return the relay session id this connection transacts under."""
        return self._session_id

    @property
    def auth_token(self) -> str:
        """Return the bearer token configured on this connection (or empty)."""
        return self._auth_token

    @property
    def lease_token(self) -> str:
        """Return the card lease this connection presents (or empty)."""
        return self._lease_token

    @property
    def esim_port(self) -> int | str | None:
        """The eSIM port sent with every request, or None."""
        return self._esim_port

    @property
    def esim_generation(self) -> int | None:
        """The far side's card session generation as its /status last reported it, or None."""
        return self._esim_generation

    def _port_fields(self) -> dict[str, Any]:
        if self._esim_port is None:
            return {}
        return {"port": self._esim_port}

    def connect(self, protocol: Any = None) -> None:
        """Connect to the physical card via the configured PCSC or serial backend."""
        del protocol
        payload = self._request_json(self._status_url, method="GET")
        atr_hex = str(payload.get("atr", "") or "").strip()
        esim_status = payload.get("esim")
        if self._esim_port is not None and isinstance(esim_status, dict):
            # A port's ATR is its LSE's, from reset LSE (TS 102 221 v18.4 clause 11.1.25),
            # once the far side has opened the port; before that the card's.
            generation = esim_status.get("generation")
            self._esim_generation = int(generation) if isinstance(generation, int) else None
            port_atrs = esim_status.get("atrs")
            if isinstance(port_atrs, dict):
                atr_hex = str(port_atrs.get(str(self._esim_port), "") or atr_hex).strip()
        try:
            self._atr = list(bytes.fromhex(atr_hex)) if len(atr_hex) > 0 else []
        except ValueError as exc:
            raise RuntimeError(f"Card relay returned invalid ATR hex: {atr_hex}") from exc
        self._connected = True

    def disconnect(self) -> None:
        """Close the relay session and hand a clean card back.

        Best-effort by design: this runs on shell teardown, so a relay
        that has already gone away, a revoked token, or a slow link
        must not turn "the shell exited" into a traceback. Failing to
        notify only costs the next consumer a dirty card, which is the
        pre-existing behaviour.
        """
        was_announced = self._session_announced
        self._connected = False
        self._session_announced = False
        if was_announced is False:
            # Nothing ever reached the card under this session id, so
            # there is no state to clear and no reason to bounce a
            # modem that may be mid-session.
            return
        try:
            self._request_json(
                self._card_reset_url,
                method="POST",
                request_json={"sessionId": self._session_id, "boundary": "end", **self._port_fields()},
            )
        except Exception as relay_error:  # noqa: BLE001 - teardown must not raise
            _LOGGER.debug(
                "card_backend: relay session end for %s was not acknowledged (%s: %s).",
                self._session_id,
                relay_error.__class__.__name__,
                relay_error,
            )

    def getATR(self):
        if self._connected is False:
            self.connect()
        return list(self._atr)

    def transmit(self, apdu):
        """Transmit a C-APDU and return the R-APDU bytes."""
        if self._connected is False:
            self.connect()
        apdu_bytes = bytes(apdu)
        payload = self._request_json(
            self._endpoint,
            method="POST",
            request_json={
                "apdu": apdu_bytes.hex().upper(),
                "sessionId": self._session_id,
                **self._port_fields(),
            },
        )
        # Marked only after the first APDU is accepted, so a session
        # that never reached the card does not trigger an end-of-session
        # power-cycle on teardown.
        self._session_announced = True
        data_hex = str(payload.get("data", "") or "").strip()
        sw1_hex = str(payload.get("sw1", "") or "").strip()
        sw2_hex = str(payload.get("sw2", "") or "").strip()
        if len(sw1_hex) == 0 or len(sw2_hex) == 0:
            raise RuntimeError("Card relay response is missing status words.")
        try:
            data = list(bytes.fromhex(data_hex)) if len(data_hex) > 0 else []
            sw1 = int(sw1_hex, 16)
            sw2 = int(sw2_hex, 16)
        except ValueError as exc:
            raise RuntimeError(f"Card relay response contained invalid hex fields: {payload}") from exc
        return data, sw1, sw2

    def esim_port_reset(self) -> bytes:
        """Reset LSE on this connection's port on the far side (TS 102 221 v18.4 clause 11.1.25).

        The far side's card session sends it; the other ports are untouched.
        Returns the LSE's ATR. Only for a connection with a port: a reset of the
        whole card is the relay's physical reset, which this never asks for.
        """
        if self._esim_port is None:
            raise RuntimeError("This relay connection has no eSIM port to reset.")
        payload = self._request_json(
            self._card_reset_url,
            method="POST",
            request_json={"sessionId": self._session_id, **self._port_fields()},
        )
        atr_hex = str(payload.get("atr", "") or "").strip()
        try:
            atr = bytes.fromhex(atr_hex) if len(atr_hex) > 0 else b""
        except ValueError as exc:
            raise RuntimeError(f"Card relay returned invalid ATR hex: {atr_hex}") from exc
        generation = payload.get("generation")
        if isinstance(generation, int):
            self._esim_generation = generation
        self._atr = list(atr)
        self._connected = True
        return atr

    def _request_json(self, url: str, *, method: str, request_json: dict[str, Any] | None = None) -> dict[str, Any]:
        # Only pass the header argument when a lease is actually held, so
        # a connection without one calls exactly as it always has.
        lease_headers: dict[str, Any] = {}
        if len(self._lease_token) > 0:
            lease_headers["extra_headers"] = {CARD_LEASE_HEADER: self._lease_token}
        return _request_card_relay_json(
            url,
            method=method,
            timeout_seconds=self._timeout_seconds,
            request_json=request_json,
            auth_token=self._auth_token,
            **lease_headers,
        )


def describe_card_backend() -> str:
    """Return a multi-line human-readable description of the current backend configuration."""
    backend = get_card_backend()
    plugin_backend = active_plugin_card_backend()
    if plugin_backend is not None:
        return _describe_plugin_card_backend(plugin_backend)
    if backend != CARD_BACKEND_SIM:
        return CARD_BACKEND_READER
    quirks_path = get_sim_quirks_path()
    isdr_config_path = get_sim_isdr_config_path()
    extras: list[str] = []
    if len(isdr_config_path) > 0:
        extras.append(os.path.basename(isdr_config_path))
    if len(quirks_path) > 0:
        extras.append(os.path.basename(quirks_path))
    if len(extras) == 0:
        return CARD_BACKEND_SIM
    return f"{CARD_BACKEND_SIM} [{', '.join(extras)}]"


def _describe_plugin_card_backend(backend: PluginCardBackend) -> str:
    if backend.status is None:
        return backend.name
    # A status line is informative only; a plugin that cannot answer leaves the bare name.
    try:
        status_text = " ".join(str(backend.status() or "").split())
    except Exception as status_error:  # noqa: BLE001
        status_text = f"status unavailable: {status_error.__class__.__name__}"
    if len(status_text) == 0:
        return backend.name
    return f"{backend.name} [{status_text[:120]}]"


def esim_session_key(
    *,
    reader_index: int = 0,
    reader_name: str = "",
    readers_func: Callable[[], Any] | None = None,
) -> str:
    """The reader name a card session is registered under (yggdrasim_common/esim_ports.py).

    The virtual backend's one reader, a named reader, the relay, or the PC/SC reader at
    *reader_index*; "" when none can be named.
    """
    virtual_name = virtual_reader_name()
    if len(virtual_name) > 0:
        return virtual_name
    name = str(reader_name or "").strip()
    if len(name) == 0 and reader_index == 0:
        name = str(os.environ.get(PINNED_READER_ENV) or "").strip()
    if len(name) > 0:
        return name
    relay_url, _relay_source = _resolve_card_relay_url()
    if len(relay_url) > 0:
        return f"relay:{relay_url}"
    try:
        if readers_func is None:
            from smartcard.System import readers as readers_func
        found = list(readers_func() or [])
    except Exception:  # noqa: BLE001 -- without an enumeration there is no name
        return ""
    if 0 <= reader_index < len(found):
        return str(found[reader_index])
    return ""


def esim_session_for(
    *,
    reader_index: int = 0,
    reader_name: str = "",
    readers_func: Callable[[], Any] | None = None,
):
    """The card session open in this process for that reader, or None (never begins one)."""
    from .esim_ports import esim_card_sessions

    sessions = esim_card_sessions()
    if len(sessions) == 0:
        return None
    key = esim_session_key(reader_index=reader_index, reader_name=reader_name, readers_func=readers_func)
    session = sessions.get(key)
    if session is None or session.closed:
        return None
    return session


def create_card_connection(
    *,
    reader_index: int = 0,
    protocol: Any = None,
    readers_func: Callable[[], Any] | None = None,
    reader_name: str = "",
    esim_port: int | str | None = None,
    esim_preagreed: str = "",
):
    """Create and return a live card connection using the configured backend.

    *reader_name*, when it names a registered remote reader, selects that
    reader's relay ahead of any ambient relay configuration: it is a
    per-request choice, while the env var and the runtime marker are
    process-wide defaults.

    *esim_port* (a port number or ``"isdr"``) asks for a port of the reader's card
    session (yggdrasim_common/esim_ports.py), begun here when there is none; a card
    whose ATR offers no LSIs gets port 0 as today and a refusal for any other port.
    Without a port, a card session open for the reader gives its port 0, the port the
    card selects at the start of a card session (TS 102 221 v18.4 §11.1.25.1); without
    one the connection is today's. *esim_preagreed* (``A1:3``) takes a pre-agreed LSI
    configuration in place of configure LSIs (TS 102 221 v18.4 §7.5).
    """
    if esim_port is None:
        # A GUI action's port (esim_ports.ACTION_ESIM_PORT), else a shell's --esim-port
        # (yggdrasim_common/esim_port_args.py), reaches every connection it opens.
        from .esim_port_args import env_esim_port, env_preagreed
        from .esim_ports import ACTION_ESIM_PORT

        esim_port = ACTION_ESIM_PORT.get()
        if esim_port is None:
            esim_port = env_esim_port()
        esim_preagreed = esim_preagreed or env_preagreed()
    if esim_port is None:
        session = esim_session_for(reader_index=reader_index, reader_name=reader_name, readers_func=readers_func)
        if session is not None:
            view = session.view(0)
            view.connect()
            return view
        return _create_raw_card_connection(
            reader_index=reader_index, protocol=protocol, readers_func=readers_func, reader_name=reader_name
        )
    from . import esim_ports

    relay_connection = _relay_port_connection(
        reader_index=reader_index, protocol=protocol, reader_name=reader_name, esim_port=esim_port
    )
    if relay_connection is not None:
        return relay_connection
    key = esim_session_key(reader_index=reader_index, reader_name=reader_name, readers_func=readers_func)
    if len(key) == 0:
        raise RuntimeError("No smart card readers found.")
    from .esim_port_args import env_modes, env_preagreed

    esim_preagreed = esim_preagreed or env_preagreed()
    preagreed = esim_ports.parse_preagreed(esim_preagreed) if len(str(esim_preagreed or "").strip()) > 0 else None
    modes = env_modes() or esim_ports.DEFAULT_PROPOSED_MODES
    hold_lock = False
    if len(virtual_reader_name()) == 0:
        from .reader_claims import is_local_reader

        hold_lock = not key.startswith("relay:") and is_local_reader(key)
    return esim_ports.connection_for_port(
        lambda: _create_raw_card_connection(
            reader_index=reader_index, protocol=protocol, readers_func=readers_func, reader_name=reader_name
        ),
        key,
        esim_port,
        hold_reader_lock=hold_lock,
        preagreed=preagreed,
        modes=modes,
    )


def _relay_port_connection(
    *,
    reader_index: int = 0,
    protocol: Any = None,
    reader_name: str = "",
    esim_port: int | str,
):
    """A relay connection that sends *esim_port* to the far side, when the card is behind a relay; else None.

    The card session of a card behind a relay is the far side's (the HIL bridge or
    the card bridge with ``--esim``): this process sends the port with every request
    and runs no session of its own over the relay (design yggdrasim-mep.md 7.5).
    The relay is chosen as :func:`_create_raw_card_connection` chooses it: a named
    remote reader, then the relay URL; the simulator, a plugin backend and the
    virtual reader are never behind a relay. A relay from the runtime marker that
    does not answer gives None, so the local reader is used as without a port.
    """
    from .apdu_recorder import wrap_connection
    from . import esim_ports
    from .remote_readers import lookup_remote_reader

    port = esim_ports.parse_esim_port(esim_port)
    if is_simulated_card_backend() or active_plugin_card_backend() is not None or len(virtual_reader_name()) > 0:
        return None
    name = str(reader_name or "").strip()
    if len(name) == 0 and reader_index == 0:
        name = str(os.environ.get(PINNED_READER_ENV) or "").strip()
    remote_binding = lookup_remote_reader(name)
    if remote_binding is not None:
        remote_connection = RelayCardConnection(
            remote_binding.relay_url, auth_token=remote_binding.auth_token, esim_port=port
        )
        remote_connection.connect(protocol)
        return wrap_connection(remote_connection, source=f"remote-reader:{remote_binding.name}")
    if len(name) > 0:
        # A named local reader is reached locally, as without a port.
        return None
    relay_url, relay_source = _resolve_card_relay_url()
    if len(relay_url) == 0:
        return None
    relay_token = _resolve_card_relay_token(allow_marker=relay_source == "marker")
    relay_connection = RelayCardConnection(relay_url, auth_token=relay_token, esim_port=port)
    try:
        relay_connection.connect(protocol)
    except Exception as relay_error:
        if relay_source == "env":
            raise
        _LOGGER.info(
            "card_backend: relay %s unreachable (%s: %s); falling back to local reader.",
            relay_url,
            relay_error.__class__.__name__,
            relay_error,
        )
        return None
    return wrap_connection(relay_connection, source=f"relay#{reader_index}")


def _create_raw_card_connection(
    *,
    reader_index: int = 0,
    protocol: Any = None,
    readers_func: Callable[[], Any] | None = None,
    reader_name: str = "",
):
    # Defer the import so the recorder module isn't dragged in until a
    # connection is actually being created -- keeps cold-start cheap for
    # CLI tools that never touch a card.
    from .apdu_recorder import wrap_connection
    from .remote_readers import lookup_remote_reader

    # A shell the GUI terminal starts carries the top-bar reader in
    # YGGDRASIM_READER. It stands in only where the caller chose nothing (no
    # name, the default index), and a reader of that name has to be there:
    # another card is never taken in its place.
    pinned_reader = ""
    if len(str(reader_name or "").strip()) == 0 and reader_index == 0:
        pinned_reader = str(os.environ.get(PINNED_READER_ENV) or "").strip()
        reader_name = pinned_reader

    if is_simulated_card_backend():
        from SIMCARD.connection import SimulatedCardConnection

        connection = SimulatedCardConnection()
        connection.connect(protocol)
        return wrap_connection(connection, source="simulator")

    plugin_backend = active_plugin_card_backend()
    if plugin_backend is not None:
        # The plugin's card answers whatever reader is named, as the
        # simulator does; a remote or PC/SC reader is not reached.
        plugin_connection = plugin_backend.connect(protocol=protocol, reader_name=reader_name)
        if plugin_connection is None:
            raise RuntimeError(f"card backend {plugin_backend.name!r} returned no connection.")
        return wrap_connection(plugin_connection, source=f"backend:{plugin_backend.name}")

    remote_binding = lookup_remote_reader(reader_name)
    if remote_binding is not None:
        # No fallback here, unlike the marker branch below. The caller named
        # this reader, so a dead relay must surface as a failure rather than
        # silently binding the session to whichever card sits in the
        # operator's first local reader.
        remote_connection = RelayCardConnection(
            remote_binding.relay_url,
            auth_token=remote_binding.auth_token,
        )
        remote_connection.connect(protocol)
        return wrap_connection(
            remote_connection,
            source=f"remote-reader:{remote_binding.name}",
        )

    relay_url, relay_source = _resolve_card_relay_url()
    if len(relay_url) > 0:
        relay_token = _resolve_card_relay_token(allow_marker=relay_source == "marker")
        relay_connection = RelayCardConnection(relay_url, auth_token=relay_token)
        try:
            relay_connection.connect(protocol)
        except Exception as relay_error:
            # If the operator explicitly set YGGDRASIM_CARD_RELAY_URL, a failure
            # to reach it is fatal; if the URL came from the runtime marker we
            # fall back to local readers so stale markers don't wedge startup.
            if relay_source == "env":
                raise
            _LOGGER.info(
                "card_backend: relay %s unreachable (%s: %s); falling back to local reader.",
                relay_url,
                relay_error.__class__.__name__,
                relay_error,
            )
        else:
            return wrap_connection(
                relay_connection,
                source=f"relay#{reader_index}",
            )

    if readers_func is None:
        from smartcard.System import readers as default_readers

        readers_func = default_readers
    reader_list = readers_func()
    if len(reader_list) == 0:
        raise RuntimeError("No smart card readers found.")
    if len(pinned_reader) > 0:
        names = [str(reader) for reader in reader_list]
        if pinned_reader not in names:
            raise RuntimeError(
                f"Reader {pinned_reader!r} ({PINNED_READER_ENV}) is not attached. "
                f"Detected readers: {', '.join(names)}."
            )
        reader_index = names.index(pinned_reader)
    if reader_index < 0 or reader_index >= len(reader_list):
        raise RuntimeError(
            f"Reader index {reader_index} is out of range. Detected readers: {len(reader_list)}."
        )
    connection = reader_list[reader_index].createConnection()
    # pyscard defaults disposition to ``SCARD_UNPOWER_CARD``, which means
    # the card gets power-cycled every time this connection closes. That
    # is a problem whenever multiple handles share the same reader --
    # e.g. the reader-bar poll grabbing ATRs while an scp03 scan session
    # is live: when the poll handle disconnects, pcscd honours UNPOWER
    # and the live session's card state (selected DF, secure channel,
    # transient-memory slots) is torn down silently. Passing
    # ``SCARD_LEAVE_CARD`` keeps the card powered up so long as *any*
    # handle is still open, which is exactly what we want for a shared
    # desktop UI that can open many concurrent sessions against the
    # same reader.
    try:
        from smartcard.scard import SCARD_LEAVE_CARD as _SCARD_LEAVE_CARD
    except Exception:  # noqa: BLE001 -- pyscard shim may omit scard consts
        _SCARD_LEAVE_CARD = 0
    def _connect_with_leave_card() -> None:
        try:
            if protocol is None:
                connection.connect(disposition=_SCARD_LEAVE_CARD)
            else:
                connection.connect(protocol, disposition=_SCARD_LEAVE_CARD)
            return
        except TypeError:
            # Older pyscard releases lack the ``disposition`` kwarg on
            # ``connect``; fall back and patch the attribute directly.
            pass
        if protocol is None:
            connection.connect()
        else:
            connection.connect(protocol)
        try:
            connection.disposition = _SCARD_LEAVE_CARD
        except Exception:  # noqa: BLE001
            pass
    _connect_with_leave_card()
    # Pre-resolve a stable name for the recorder source so the GUI's
    # APDU dock can group rows per-reader at a glance. Falls back to
    # the raw index when the reader exposes no name.
    try:
        reader_name = str(reader_list[reader_index]) or f"pcsc#{reader_index}"
    except Exception:  # noqa: BLE001 -- exotic reader objects
        reader_name = f"pcsc#{reader_index}"
    return wrap_connection(connection, source=reader_name)
